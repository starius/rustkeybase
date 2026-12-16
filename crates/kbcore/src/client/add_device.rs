//! "Add a device" (kex2 provisioner, docs/protocol/kex2.md §6): this device signs a new
//! computer or phone into the account, as the official Devices → Add a device does. It shows
//! a secret phrase (and QR code) for the new device, or takes the new device's phrase; after the
//! new device says hello, the user confirms its name and type; then we counter-sign its key,
//! send it our per-user key and the LKS part of the passphrase stream, and wait until our
//! Merkle-anchored sigchain shows it.
//!
//! The LKS material comes from the paper key or device that signed this one in (or sign-up),
//! from the Keybase password entered once ([`Client::enter_keybase_password`]), or, for
//! devices from before rustkeybase kept it, from [`Client::recover_key_storage`]. Never logged.

use super::*;
use crate::kex2::provisioner::{self as prov, Candidate};
use crate::kex2::provisionee::Lks;
use crate::kex2::{self as k, ApiRouter, Channel, Secret, SecretType};
use crate::vault::StoredLks;
use tokio::time::Instant as TokioInstant;

/// How long we wait for the new device to connect (Go waits up to an hour).
const CONNECT_WAIT: Duration = Duration::from_secs(30 * 60);
/// How long the new device may take to answer `hello2`.
const HELLO_WAIT: Duration = Duration::from_secs(2 * 60);
/// How long it may take to post itself after our counter signature.
const POST_WAIT: Duration = Duration::from_secs(5 * 60);

/// Why this device cannot add devices, for accounts with a random password: it was signed in
/// by a rustkeybase that did not yet keep the key-storage secret (the app no longer makes such
/// devices; `kbcli lks-recover` repairs them).
pub const NO_PASSWORD: &str = "This device was signed in by an older version of rustkeybase and can't add devices or make paper keys. Add the new device from another of your devices, or log out and sign in again.";
/// The same, when the login could not get the secret (see [`AddDeviceReadiness::NeedSecret`]).
pub const LKS_FETCH_FAILED: &str = "This device couldn't fetch its key-protection secret at sign-in, so it can't add devices or make paper keys. Add the new device from another of your devices, or log out and sign in again.";
/// What to do when the key-storage secret is missing or outdated.
pub const NEED_SECRET: &str = "To add a device or make a paper key, rustkeybase needs your Keybase password once (Devices \u{2192} Add a device asks for it).";

/// Whether this device can approve new devices (and make paper keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddDeviceReadiness {
    Ready,
    /// The account's key-storage secret (LKS client half) is missing, or outdated if
    /// `changed` (the Keybase password changed since). The Keybase password gives it
    /// ([`Client::enter_keybase_password`]) unless the account has a random one
    /// (`random_password`, see [`NO_PASSWORD`]; `kbcli lks-recover` repairs those).
    /// `fetch_failed`: the login that made this device could not get it (rather than an older
    /// version never fetching it): see [`LKS_FETCH_FAILED`].
    NeedSecret { changed: bool, random_password: bool, fetch_failed: bool },
}

/// Where [`Client::recover_key_storage`] found the key-storage secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LksSource {
    /// The vault already had the current one.
    Vault,
    /// Keybase's copy for this device's own encryption key.
    OwnKey,
    /// Keybase's copy for the paper key.
    PaperKey,
}

/// The new device, as it introduced itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDeviceInfo {
    pub name: String,
    /// `desktop` or `mobile`.
    pub typ: String,
}

/// An "Add a device" in progress: show [`AddDevice::phrase`] (and its QR code) for the new
/// device, or give it the new device's phrase with [`AddDevice::enter_phrase`];
/// [`Client::add_device_hello`] waits for the new device, [`Client::add_device_finish`] adds it
/// once the user confirmed. Cheap to clone; clones share the state.
#[derive(Clone)]
pub struct AddDevice(Arc<Adding>);

struct Adding {
    /// The session it was started in: it runs only there.
    online: Weak<Online>,
    other: OtherDevice,
    uid: String,
    phrase: Zeroizing<String>,
    own: Secret,
    typed: mpsc::Sender<Secret>,
    rx: Mutex<Option<mpsc::Receiver<Secret>>>,
    cancel: watch::Sender<bool>,
    /// After hello: the channel, the checked device and the chain tail our link extends.
    stage: tokio::sync::Mutex<Option<Stage>>,
}

struct Stage {
    ch: Channel,
    candidate: Candidate,
    tail: Option<(u64, LinkId)>,
}

impl std::fmt::Debug for AddDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddDevice")
            .field("other", &self.0.other)
            .finish_non_exhaustive()
    }
}

impl AddDevice {
    /// Our secret phrase, for the new device (also what the QR code holds).
    pub fn phrase(&self) -> &str {
        &self.0.phrase
    }

    pub fn other(&self) -> OtherDevice {
        self.0.other
    }

    /// The phrase the new device shows. Fails with the official hint if it is not a phrase.
    pub async fn enter_phrase(&self, phrase: &str) -> Result<()> {
        let norm = k::normalize_phrase(phrase);
        if *norm == *self.0.phrase {
            return Err(client_err(
                "That is this device's own phrase: type the one shown on the new device.",
            ));
        }
        let s = k::secret_from_phrase(&norm, &self.0.uid).await?;
        self.0
            .typed
            .try_send(s)
            .map_err(|_| client_err("a phrase was already entered"))
    }

    /// Stop: a pending [`Client::add_device_hello`] or [`Client::add_device_finish`] fails.
    pub fn cancel(&self) {
        self.0.cancel.send_replace(true);
    }

    async fn cancelled(&self) {
        let mut c = self.0.cancel.subscribe();
        let _ = c.wait_for(|c| *c).await;
    }
}

/// The vault's LKS material, if any.
fn stored_lks(store: &Store) -> Result<Option<Lks>> {
    let s = store.read(|d| d.device.as_ref().and_then(|x| x.lks.clone()));
    let Some(s) = s else { return Ok(None) };
    let half = Zeroizing::new(hex::decode(s.client_half.expose()).unwrap_or_default());
    let client_half = crate::crypto::secret32(&half)
        .ok_or_else(|| client_err("the stored key-storage secret is damaged"))?;
    Ok(Some(Lks {
        client_half,
        generation: s.generation,
    }))
}

/// How the vault keeps `lks`.
pub(super) fn to_stored(lks: &Lks) -> StoredLks {
    StoredLks {
        client_half: SecretString::new(hex::encode(lks.client_half.as_ref())),
        generation: lks.generation,
    }
}

/// Go's `DeviceKeygen.pushLKS` for our own device: a fresh LKS server half (Go's local key
/// storage uses it; ours does not, so it is not kept) and the client half sealed to our
/// encryption key, so `passphrase/recover` with our key finds it later.
async fn post_own_lks(api: &Api, device_id: &str, dh: &crate::crypto::DhKey, lks: &Lks) -> Result<()> {
    let half = Zeroizing::new(crate::crypto::random_bytes::<32>());
    crate::signup::post_device_lks(api, device_id, "desktop", &half, lks.generation, &lks.client_half, &dh.kid()).await
}

/// After provisioning (`li` is the new device, on our chain): post its key storage if the
/// vault got the secret (from the paper key, or the device that signed it in). Best effort: a
/// failure is logged; the secret in the vault still works, and adding a device repairs it.
pub(super) async fn post_stored_lks(store: &Store, li: &LoggedIn) {
    let lks = match stored_lks(store) {
        Ok(Some(l)) => l,
        _ => return,
    };
    if let Err(e) = post_own_lks(&li.api, &li.device_id, &li.keys.dh, &lks).await {
        crate::log::failed(module_path!(), "posting this device's key storage", &e);
    }
}

/// The account's current passphrase generation: the newest any of its devices has its local
/// key storage at (`key/fetch_private`, as Go's `SyncAndCheckIfOutdated` reads its own). `None`
/// if no device reports one.
async fn current_generation(api: &Api) -> Result<Option<i64>> {
    let r = api
        .get_json("key/fetch_private", &[], Auth::Required, &[SC_OK])
        .await?;
    Ok(r["devices"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, d)| d["passphrase_generation"].as_i64())
        .max())
}

impl Online {
    fn not_paper(&self) -> Result<()> {
        if self.paper_only {
            return Err(client_err(
                "this app acts as your paper key: log out and log in again to sign this computer in as a device",
            ));
        }
        Ok(())
    }

    /// Whether the vault holds the account's current key-storage secret. `Err(changed)`:
    /// missing, or outdated if `changed` (the Keybase password changed since).
    async fn lks_ready(&self) -> Result<std::result::Result<(), bool>> {
        self.not_paper()?;
        let current = current_generation(&self.api).await?;
        match stored_lks(&self.store)?.map(|l| l.generation) {
            Some(g) if current.is_none_or(|c| g >= c) => Ok(Ok(())),
            stored => Ok(Err(stored.is_some())),
        }
    }

    /// Recovery for devices provisioned before rustkeybase kept the secret (`kbcli
    /// lks-recover`; the app never makes such devices): first Keybase's copy for this
    /// device's own encryption key (Go's `fetchLKS`; there if the device ever posted its
    /// `device/update`, re-sealed at each password change), then one of our paper keys.
    async fn recover(&self, paper: Option<&str>) -> Result<LksSource> {
        if self.lks_ready().await?.is_ok() {
            return Ok(LksSource::Vault);
        }
        let current = current_generation(&self.api).await?;
        match crate::passphrase::recover_lks(&self.api, &self.keys.dh).await {
            Ok(l) if current.is_none_or(|c| l.generation >= c) => {
                self.keep_lks(&l).await?;
                return Ok(LksSource::OwnKey);
            }
            Ok(_) => crate::log_debug!("own key-storage secret: outdated"),
            Err(e) => crate::log_debug!("own key-storage secret: {}", e.kind()),
        }
        let Some(phrase) = paper else {
            return Err(client_err(
                "Keybase has no key-storage secret for this device; give a paper key",
            ));
        };
        self.enter_paper(phrase).await?;
        Ok(LksSource::PaperKey)
    }

    async fn readiness(&self) -> Result<AddDeviceReadiness> {
        Ok(match self.lks_ready().await? {
            Ok(()) => AddDeviceReadiness::Ready,
            Err(changed) => AddDeviceReadiness::NeedSecret {
                changed,
                random_password: crate::passphrase::has_random_password(&self.api).await?,
                fetch_failed: self.store.read(|d| {
                    d.device.as_ref().is_some_and(|x| x.lks_fetch_failed && x.lks.is_none())
                }),
            },
        })
    }

    /// Keep `lks` as this device's key-storage secret (current: checked by the caller).
    async fn keep_lks(&self, lks: &Lks) -> Result<()> {
        let stored = to_stored(lks);
        let id = self.device_id.clone();
        self.store
            .update(move |d| match d.device.as_mut() {
                Some(x) if x.id == id && !x.pending => {
                    x.lks = Some(stored);
                    x.lks_fetch_failed = false;
                    Ok(true)
                }
                _ => Err(client_err("this vault's device changed")),
            })
            .await
    }

    /// After the secret came from a password or a paper key: if the server has no current copy
    /// for this device's own key, post one (Go's `pushLKS`, which every Go device made when it
    /// was provisioned), so it is found again with this device's key alone.
    async fn repair_own_lks(&self, lks: &Lks) {
        match crate::passphrase::recover_lks(&self.api, &self.keys.dh).await {
            Ok(l) if l.generation >= lks.generation => {}
            _ => {
                if let Err(e) = post_own_lks(&self.api, &self.device_id, &self.keys.dh, lks).await {
                    crate::log::failed(module_path!(), "posting this device's key storage", &e);
                }
            }
        }
    }

    async fn enter_password(&self, password: &str) -> Result<()> {
        self.not_paper()?;
        if crate::passphrase::has_random_password(&self.api).await? {
            return Err(client_err(NO_PASSWORD));
        }
        let me = self.me();
        let lks =
            crate::passphrase::lks_from_password(&me.user.username, &me.user.uid, password).await?;
        self.keep_lks(&lks).await?;
        self.repair_own_lks(&lks).await;
        Ok(())
    }

    /// The key-storage secret from one of our paper keys (Go's `fetchLKS` with the paper key's
    /// encryption key, as paper-key provisioning reads it). The phrase and the paper keys are
    /// wiped when this returns; nothing of them is kept.
    async fn enter_paper(&self, phrase: &str) -> Result<()> {
        self.not_paper()?;
        let paper = super::paper_keys(phrase).await?;
        self.reload_me().await?;
        super::paper_device(&self.me().user, &paper)?;
        let lks = crate::passphrase::recover_lks(&self.api, &paper.dh)
            .await
            .map_err(|e| {
                crate::log::failed(module_path!(), "reading the key-storage secret", &e);
                client_err("Keybase has no key-storage secret for this paper key. Try another paper key, or add the new device from another device of yours.")
            })?;
        drop(paper);
        let current = current_generation(&self.api).await?;
        if current.is_some_and(|c| lks.generation < c) {
            return Err(client_err(
                "Keybase's copy of the key-storage secret for this paper key is outdated. Try another paper key, or add the new device from another device of yours.",
            ));
        }
        self.keep_lks(&lks).await?;
        self.repair_own_lks(&lks).await;
        Ok(())
    }

    /// Our checked self and LKS material, ready to approve a device.
    pub(super) async fn approver(&self) -> Result<Lks> {
        self.not_paper()?;
        self.revoke_barrier().await?;
        self.reload_me().await?;
        if self.lks_ready().await?.is_err() {
            return Err(client_err(NEED_SECRET));
        }
        stored_lks(&self.store)?.ok_or_else(|| client_err(NEED_SECRET))
    }

    /// Connect, say hello with our skeleton link and our session, and check the answer.
    async fn hello(&self, ad: &AddDevice, mut rx: mpsc::Receiver<Secret>) -> Result<Stage> {
        let me_dev = super::kex2::device_bytes(&self.device_id)?;
        let router = Arc::new(ApiRouter(Api::new()?));
        let deadline = TokioInstant::now() + CONNECT_WAIT;
        let mut ch = Channel::connect(router, me_dev, ad.0.own.clone(), &mut rx, deadline).await?;
        let r = async {
            self.approver().await?;
            let me = self.me();
            let root = self.merkle.root(&self.api, crate::merkle::FRESHNESS).await?;
            let s = self
                .api
                .post_form("new_session", &[], Auth::Required, &[SC_OK])
                .await?;
            let token = Zeroizing::new(s["session"].as_str().unwrap_or_default().to_string());
            let csrf = Zeroizing::new(s["csrf_token"].as_str().unwrap_or_default().to_string());
            if token.is_empty() {
                return Err(client_err("the server gave no session for the new device"));
            }
            let skel = prov::skeleton(&me.user, &self.keys.sig.kid(), &root, provision::unix_now())?;
            let arg = prov::hello2_arg(&me.user.uid, &token, &csrf, &skel)?;
            let res = ch
                .call(k::HELLO2, arg, TokioInstant::now() + HELLO_WAIT)
                .await?
                .map_err(|e| {
                    if e.contains("protocol not found") {
                        client_err("the new device runs a Keybase version too old to be added")
                    } else {
                        client_err(format!("the new device refused: {e}"))
                    }
                })?;
            let candidate = prov::check_hello(&me.user, &skel, &res)?;
            Ok((candidate, me.user.tail))
        }
        .await;
        match r {
            Ok((candidate, tail)) => Ok(Stage {
                ch,
                candidate,
                tail,
            }),
            Err(e) => {
                ch.close().await;
                Err(e)
            }
        }
    }

    /// Counter-sign under the publication fence, let the new device post, and wait for it on
    /// our Merkle-anchored chain.
    async fn add(&self, st: &mut Stage) -> Result<()> {
        // Key publication: held until the new device is on our chain (or we gave up), so no
        // revocation runs meanwhile (and none is pending).
        let _keys = self.publish_fence().await?;
        let lks = self.approver().await?;
        let me = self.me();
        if me.user.tail != st.tail {
            return Err(client_err(
                "your account changed while the new device was connecting; please start again",
            ));
        }
        let c = &st.candidate;
        let cs = prov::counter_sign(c, &self.keys, &me.user, &me.puks, &lks)?;
        drop(lks);
        let posted = st
            .ch
            .call(k::DID_COUNTER_SIGN2, cs.arg, TokioInstant::now() + POST_WAIT)
            .await;
        st.ch.close().await;
        let pin = me.user.eldest.clone();
        let wait = |polls| {
            provision::wait_for_link(
                &self.api,
                &self.merkle,
                &me.user.uid,
                pin.as_ref(),
                c.seqno,
                &cs.link_id,
                polls,
            )
        };
        let u = match posted {
            Ok(Ok(_)) => wait(PROVISION_POLLS).await?,
            // It may have posted before failing: our chain tells.
            Ok(Err(e)) => wait(RECONCILE_POLLS)
                .await
                .map_err(|_| client_err(format!("the new device failed to add itself: {e}")))?,
            Err(e) => {
                crate::log::failed(module_path!(), "adding a device", &e);
                wait(RECONCILE_POLLS).await.map_err(|_| e)?
            }
        };
        if !prov::is_added(&u, c, &cs.link_id) {
            return Err(client_err(
                "our sigchain does not show the new device as we signed it",
            ));
        }
        self.store.update(|d| pin_user(d, &u)).await?;
        self.reload_me().await
    }
}

impl Client {
    async fn adding_online(&self, ad: &AddDevice) -> Result<Arc<Online>> {
        let o = self.online().await?;
        if !ad.0.online.upgrade().is_some_and(|x| Arc::ptr_eq(&x, &o)) {
            return Err(client_err(
                "this was started before a lock or another login; start again",
            ));
        }
        Ok(o)
    }

    /// Whether this device can approve new devices now (it needs the account's current
    /// key-storage secret: from the paper key or device that signed it in, or the Keybase
    /// password entered once).
    pub async fn add_device_readiness(&self) -> Result<AddDeviceReadiness> {
        let o = self.online().await?;
        o.guard(timed("add device", o.readiness())).await
    }

    /// Check the Keybase password with the server (a passphrase login, as Go's) and keep only
    /// the key-storage secret it yields (its LKS client half and generation) in the vault.
    /// Fails with [`NO_PASSWORD`] if the account has none, and with
    /// [`crate::passphrase::BAD_PASSWORD`] if it is wrong.
    pub async fn enter_keybase_password(&self, password: &str) -> Result<()> {
        let o = self.online().await?;
        o.guard(timed("password", o.enter_password(password))).await
    }

    /// Recover the key-storage secret of a device that lacks it (see [`LksSource`]): with
    /// this device's own key, else with the paper key `paper` (used once, not kept).
    pub async fn recover_key_storage(&self, paper: Option<&str>) -> Result<LksSource> {
        let o = self.online().await?;
        o.guard(timed("key storage", o.recover(paper))).await
    }

    /// Whether the account has a random password nobody knows (`user/has_random_pw`, as Go's
    /// `LoadPassphraseStateFromRemote`): then it signs in on new devices only with a paper key
    /// or from another device, and cannot be recovered with a password.
    pub async fn has_random_password(&self) -> Result<bool> {
        let o = self.online().await?;
        o.guard(timed("password state", crate::passphrase::has_random_password(&o.api)))
            .await
    }

    /// Start adding a new computer or phone: check this device may approve one (an active
    /// device, no revocation pending, current key-storage secret), make our phrase.
    pub async fn start_add_device(&self, other: OtherDevice) -> Result<AddDevice> {
        let o = self.online().await?;
        let (uid, phrase, own) = o
            .guard(timed("add device", async {
                o.approver().await?;
                let t = SecretType::for_devices(other == OtherDevice::Phone);
                let phrase = k::generate_phrase(t);
                let uid = o.me().user.uid.clone();
                let (p, u) = (phrase.clone(), uid.clone());
                let own = tokio::task::spawn_blocking(move || k::derive_secret(&p, t, &u))
                    .await
                    .map_err(client_err)??;
                Ok((uid, phrase, own))
            }))
            .await?;
        let (typed, rx) = mpsc::channel(1);
        Ok(AddDevice(Arc::new(Adding {
            online: Arc::downgrade(&o),
            other,
            uid,
            phrase,
            own,
            typed,
            rx: Mutex::new(Some(rx)),
            cancel: watch::channel(false).0,
            stage: tokio::sync::Mutex::new(None),
        })))
    }

    /// Wait for the new device (up to 30 minutes) and check its hello: returns its name and
    /// type for the user to confirm with [`Client::add_device_finish`].
    pub async fn add_device_hello(&self, ad: &AddDevice) -> Result<NewDeviceInfo> {
        let o = self.adding_online(ad).await?;
        let rx = ad
            .0
            .rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| client_err("this device addition already ran"))?;
        let r = o
            .guard(async {
                tokio::select! {
                    r = o.hello(ad, rx) => r,
                    _ = ad.cancelled() => Err(client_err("cancelled")),
                }
            })
            .await;
        let st = r.inspect_err(|e| crate::log::failed(module_path!(), "adding a device", e))?;
        let info = NewDeviceInfo {
            name: st.candidate.name.clone(),
            typ: st.candidate.typ.clone(),
        };
        *ad.0.stage.lock().await = Some(st);
        Ok(info)
    }

    /// After [`Client::add_device_hello`]: with `approve`, counter-sign the new device and wait
    /// until our Merkle-anchored sigchain shows it (not cancellable: the new device may be
    /// added at any moment); without, tell it no (close the channel).
    pub async fn add_device_finish(&self, ad: &AddDevice, approve: bool) -> Result<NewDeviceInfo> {
        let o = self.adding_online(ad).await?;
        let mut st = ad
            .0
            .stage
            .lock()
            .await
            .take()
            .ok_or_else(|| client_err("the new device has not connected"))?;
        let info = NewDeviceInfo {
            name: st.candidate.name.clone(),
            typ: st.candidate.typ.clone(),
        };
        if !approve {
            st.ch.close().await;
            return Err(client_err("cancelled"));
        }
        // Once approved it runs to the end (or a lock): the new device may be added any moment.
        let r = o.guard(o.add(&mut st)).await;
        r.inspect_err(|e| crate::log::failed(module_path!(), "adding a device", e))?;
        Ok(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn own_device_record_seals_the_client_half_to_the_intended_key() {
        use crate::crypto::{DhKey, NaclEncryptionInfo};
        use serde_json::json;
        let dh = DhKey::from_secret(&[7; 32]);
        let lks = Lks { client_half: Zeroizing::new([19; 32]), generation: 4 };
        let (api, server) = crate::test_http::serve(vec![json!({"status":{"code":0}})]).await;
        post_own_lks(&api, "test-device", &dh, &lks).await.unwrap();
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/_/api/1.0/device/update.json");
        assert_eq!(request.headers["x-keybase-session"], "mock-token");
        let fields: HashMap<_, _> = url::form_urlencoded::parse(request.body.as_bytes()).into_owned().collect();
        assert_eq!(fields["device_id"], "test-device");
        assert_eq!(fields["type"], "desktop");
        assert_eq!(fields["ppgen"], "4");
        assert_eq!(fields["kid"], dh.kid().to_hex());
        assert_eq!(fields["platform"], "linux");
        let server_half = hex::decode(&fields["lks_server_half"]).unwrap();
        assert_eq!(server_half.len(), 32);
        assert!(server_half.iter().any(|b| *b != 0));
        let boxed = NaclEncryptionInfo::from_armored(&fields["lks_client_half"]).unwrap();
        assert_eq!(&*boxed.open(&dh).unwrap(), lks.client_half.as_ref());
        assert!(boxed.open(&DhKey::from_secret(&[8; 32])).is_err());
    }

    #[tokio::test]
    async fn own_device_record_refusals_propagate_without_an_automatic_retry() {
        use serde_json::json;
        let dh = crate::crypto::DhKey::from_secret(&[7; 32]);
        let lks = Lks { client_half: Zeroizing::new([19; 32]), generation: 4 };
        let (api, server) = crate::test_http::serve(vec![json!({"status":{"code":202}})]).await;
        assert!(matches!(post_own_lks(&api, "test-device", &dh, &lks).await, Err(Error::Api { status, .. }) if status.code == 202));
        assert_eq!(server.await.unwrap().len(), 1);
    }

    /// The GUI runs these on a multi-threaded runtime.
    #[allow(dead_code, clippy::let_underscore_future)]
    fn futures_are_send(c: &Client, ad: &AddDevice) {
        fn send<T: Send>(_: T) {}
        send(c.add_device_readiness());
        send(c.enter_keybase_password("x"));
        send(c.recover_key_storage(Some("x")));
        send(c.has_random_password());
        send(c.start_add_device(OtherDevice::Computer));
        send(c.add_device_hello(ad));
        send(c.add_device_finish(ad, true));
    }
}
