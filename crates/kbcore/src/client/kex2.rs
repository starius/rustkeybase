//! Logging in by device-to-device provisioning (kex2, docs/protocol/kex2.md): one of the
//! account's computers or phones signs this computer in. The new device is staged, posted,
//! checked on our Merkle-anchored sigchain and installed exactly like a paper-key provisioning.

use super::*;
use crate::kex2::provisionee::Provisionee;
use crate::kex2::{self as k, ApiRouter, Channel, Secret, SecretType};
use crate::vault::Kex2Staged;
use tokio::time::Instant as TokioInstant;

/// How long we wait for the other device to connect (Go waits up to an hour).
const CONNECT_WAIT: Duration = Duration::from_secs(30 * 60);
/// How long we wait for its counter signature once it said hello.
const COUNTERSIGN_WAIT: Duration = Duration::from_secs(5 * 60);

/// What the other device is: it decides which kind of phrase we make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherDevice {
    Computer,
    Phone,
}

/// A device-to-device login in progress: show [`DeviceLogin::phrase`] (and its QR code) for
/// the other device to enter, or give it the phrase the other device shows with
/// [`DeviceLogin::enter_phrase`]; [`Client::finish_device_login`] runs the exchange.
/// Cheap to clone; clones share the state.
#[derive(Clone)]
pub struct DeviceLogin(Arc<Pending>);

struct Pending {
    /// The unlocked vault and lifecycle epoch the login was started in: it runs only there.
    store: Weak<Store>,
    epoch: u64,
    username: String,
    uid: String,
    device: provision::NewDevice,
    phrase: Zeroizing<String>,
    own: Secret,
    typed: mpsc::Sender<Secret>,
    rx: Mutex<Option<mpsc::Receiver<Secret>>>,
    cancel: watch::Sender<bool>,
}

impl std::fmt::Debug for DeviceLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceLogin")
            .field("username", &self.0.username)
            .field("device", &self.0.device.name)
            .finish_non_exhaustive()
    }
}

impl DeviceLogin {
    /// The secret phrase of this computer, for the other device (also what the QR code holds).
    pub fn phrase(&self) -> &str {
        &self.0.phrase
    }

    pub fn username(&self) -> &str {
        &self.0.username
    }

    pub fn device_name(&self) -> &str {
        &self.0.device.name
    }

    /// The phrase shown by the other device. Fails with the official hint if it is not a phrase.
    pub async fn enter_phrase(&self, phrase: &str) -> Result<()> {
        let norm = k::normalize_phrase(phrase);
        if *norm == *self.0.phrase {
            return Err(client_err(
                "That is this computer's own phrase: type the one shown on your other device.",
            ));
        }
        let s = k::secret_from_phrase(&norm, &self.0.uid).await?;
        self.0
            .typed
            .try_send(s)
            .map_err(|_| client_err("a phrase was already entered"))
    }

    /// Stop waiting ([`Client::finish_device_login`] fails).
    pub fn cancel(&self) {
        self.0.cancel.send_replace(true);
    }
}

impl Client {
    /// Start a device-to-device login of `username` as a new device named `name`: load and
    /// verify the account (Merkle-anchored), check the name, and make this computer's phrase.
    pub async fn start_device_login(
        &self,
        username: &str,
        name: &str,
        other: OtherDevice,
    ) -> Result<DeviceLogin> {
        let (store, _, epoch) = self.current().await?;
        if !store.read(empty) {
            return Err(client_err("this vault is already logged in; log out first"));
        }
        let f = async {
            let api = Api::new()?;
            let user =
                user::load_user(&api, &store.merkle(), UserRef::Name(username.trim()), None)
                    .await?;
            check_account(&store, &user)?;
            let others = user.devices.values().any(|d| {
                matches!(d.typ.as_str(), "desktop" | "mobile")
                    && user.keys.iter().any(|(kid, k)| {
                        k.sibkey
                            && user.is_active_sibkey(kid)
                            && user.kid_to_device.get(kid) == Some(&d.id)
                    })
            });
            if !others {
                return Err(client_err(
                    "this account has no active computer or phone to sign in with; use a paper key",
                ));
            }
            let name = provision::check_new_device_name(&api, &user, name).await?;
            let t = SecretType::for_devices(other == OtherDevice::Phone);
            let phrase = k::generate_phrase(t);
            let (p, uid) = (phrase.clone(), user.uid.clone());
            let own = tokio::task::spawn_blocking(move || k::derive_secret(&p, t, &uid))
                .await
                .map_err(client_err)??;
            Ok((user, name, phrase, own))
        };
        let (user, name, phrase, own) = store.guard(timed("login", f)).await?;
        let (typed, rx) = mpsc::channel(1);
        Ok(DeviceLogin(Arc::new(Pending {
            store: Arc::downgrade(&store),
            epoch,
            username: user.username.clone(),
            uid: user.uid.clone(),
            device: provision::NewDevice::generate(&name),
            phrase,
            own,
            typed,
            rx: Mutex::new(Some(rx)),
            cancel: watch::channel(false).0,
        })))
    }

    /// Run the exchange of a started device login until this computer is a device of the account
    /// (or it fails, times out or is cancelled), then start the session.
    pub async fn finish_device_login(&self, dl: &DeviceLogin) -> Result<Account> {
        let (store, _, epoch) = self.current().await?;
        let origin = || {
            let same = dl.0.store.upgrade().is_some_and(|s| Arc::ptr_eq(&s, &store));
            if !same || epoch != dl.0.epoch {
                return Err(client_err(
                    "this device login was started before a lock or another login; start again",
                ));
            }
            Ok(())
        };
        origin()?;
        let one = store.provisioning().await?;
        self.still_current(epoch)?;
        if !store.read(empty) {
            return Err(client_err("this vault is already logged in; log out first"));
        }
        let rx = dl
            .0
            .rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| client_err("this device login already ran"))?;
        let mut cancel = dl.0.cancel.subscribe();
        let f = run(self.events.clone(), store.clone(), &one, dl.clone(), rx);
        let r = store
            .guard(async {
                tokio::select! {
                    r = f => r,
                    _ = cancel.wait_for(|c| *c) => Err(client_err("cancelled")),
                }
            })
            .await;
        let o = match r {
            Ok(o) => o,
            Err(e) => {
                crate::log::failed(module_path!(), "device login", &e);
                return Err(self.abandoned(&store, &one, &dl.0.device.id, e).await);
            }
        };
        self.install(&store, epoch, &one, o, |_, _| Ok(())).await
    }

    /// A device login failed or was cancelled: a device it staged but never sent is discarded
    /// at once; one that may have been sent stays pending and is settled on the next start.
    async fn abandoned(&self, store: &Arc<Store>, one: &Provisioning, id: &str, e: Error) -> Error {
        let staged = store.read(|d| {
            d.device
                .as_ref()
                .filter(|x| x.id == id && x.pending)
                .and_then(|x| x.kex2.clone())
        });
        match staged {
            None => e,
            Some(Kex2Staged { posted: None, .. }) => {
                if let Err(e2) = unstage(store, one, id, Account0::empty()).await {
                    crate::log::failed(module_path!(), "discarding an unsent device", &e2);
                }
                e
            }
            Some(_) if e.to_string().contains("next start") => e,
            Some(_) => client_err(format!(
                "{e}; this computer may have been added: it is finished on the next start"
            )),
        }
    }
}

/// No account, device or paper key in the vault: a device login may start.
pub(super) fn empty(d: &VaultState) -> bool {
    d.username.is_empty() && d.device.is_none() && d.paper_phrase.expose().is_empty()
}

pub(super) fn device_bytes(id: &str) -> Result<[u8; 16]> {
    hex::decode(id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| client_err("bad device id"))
}

async fn run(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
    dl: DeviceLogin,
    mut rx: mpsc::Receiver<Secret>,
) -> Result<Arc<Online>> {
    if !store.read(empty) {
        return Err(client_err("this vault is already logged in; log out first"));
    }
    let p = &dl.0;
    let api = Api::new()?;
    let pin = pinned_eldest(&store, &p.uid)?;
    let mut prov = Provisionee::new(&p.uid, pin, p.device.clone(), api.clone(), store.merkle());
    let router = Arc::new(ApiRouter(api));
    let me = device_bytes(&p.device.id)?;
    let deadline = TokioInstant::now() + CONNECT_WAIT;
    let (mut ch, call) = Channel::accept(router, me, p.own.clone(), &mut rx, deadline).await?;

    // hello2: the other device's link must extend our chain, signed by an active device of ours.
    let hello = match call.method.as_str() {
        k::HELLO2 => prov.hello2(&call.arg).await,
        m => Err(client_err(format!("the other device called {m:?}"))),
    };
    if let Err(e) = answer(&mut ch, call.seqid, hello).await {
        ch.close().await;
        return Err(e);
    }
    let call = ch
        .next_call(TokioInstant::now() + COUNTERSIGN_WAIT)
        .await?;
    let accepted = match call.method.as_str() {
        k::DID_COUNTER_SIGN2 => prov.did_counter_sign2(&call.arg).await,
        m => Err(client_err(format!("the other device called {m:?}"))),
    };
    let acc = match accepted {
        Ok(a) => a,
        Err(e) => {
            let _ = ch.reply(call.seqid, Err(e.to_string())).await;
            ch.close().await;
            return Err(e);
        }
    };

    // Stage the device in the vault, post it with the other device's session, then tell the
    // other device how it went.
    let dev = &p.device;
    store.update(|d| pin_user(d, &acc.user)).await?;
    let (username, uid) = (acc.user.username.clone(), acc.user.uid.clone());
    let mut stored = StoredDevice::new(&dev.id, &dev.name, &dev.keys);
    stored.kex2 = Some(Kex2Staged {
        seqno: acc.links[0].seqno,
        posted: None,
    });
    stored.lks = acc.lks.as_ref().map(super::add_device::to_stored);
    stored.lks_fetch_failed = stored.lks.is_none();
    let staged = store
        .update_holding(one.clone(), |d| {
            if !empty(d) {
                return Err(client_err("this vault was logged in meanwhile"));
            }
            d.username = username;
            d.uid = uid;
            d.device_id = dev.id.clone();
            d.device = Some(stored);
            Ok(true)
        })
        .await;
    let posted = async {
        staged?;
        mark_posted(&store, one, &dev.id).await?;
        Ok::<_, Error>(
            acc.api
                .post_json("key/multi", &acc.body, Auth::Required, &[SC_OK])
                .await
                .map(drop),
        )
    }
    .await;
    let reply = match &posted {
        Ok(Ok(())) => Ok(Value::Nil),
        Ok(Err(e)) | Err(e) => Err(e.to_string()),
    };
    let _ = ch.reply(call.seqid, reply).await;
    ch.close().await;
    // Not staged, or not ours any more: nothing was sent.
    let sent = posted?;
    if let Err(e) = sent {
        crate::log::failed(module_path!(), "posting the new device", &e);
        // As for paper-key provisioning: the request may have been committed.
        return match finish_provisioning(&acc.user, dev, store.merkle(), RECONCILE_POLLS).await {
            Ok(li) => installed(events, store, one, li, &acc).await,
            Err(_) if provision::is_rejection(&e) => {
                unstage(&store, one, &dev.id, Account0::empty()).await?;
                Err(e)
            }
            Err(e2) => {
                crate::log::failed(module_path!(), "device login reconciliation", &e2);
                Err(client_err(format!(
                "provisioning may not have completed ({e}); the device keys are kept and it is finished on the next start"
            )))
            }
        };
    }
    let li = finish_provisioning(&acc.user, dev, store.merkle(), PROVISION_POLLS).await?;
    installed(events, store, one, li, &acc).await
}

/// Reply to the other device's call; our error is also returned.
async fn answer(ch: &mut Channel, seqid: u64, r: Result<Value>) -> Result<()> {
    match r {
        Ok(v) => ch.reply(seqid, Ok(v)).await,
        Err(e) => {
            let _ = ch.reply(seqid, Err(e.to_string())).await;
            Err(e)
        }
    }
}

/// Our sibkey link, as countersigned by the other device, is the one on our Merkle-anchored
/// chain (so it was signed by a device that was active there); then go online.
async fn installed(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
    li: LoggedIn,
    acc: &crate::kex2::provisionee::Accepted,
) -> Result<Arc<Online>> {
    let sib = &acc.links[0];
    if li.user.link_ids.get(sib.seqno as usize - 1) != Some(&sib.link_id) {
        return Err(client_err(
            "our sigchain does not hold the link the other device signed",
        ));
    }
    check_account(&store, &li.user)?;
    provisioned(&store, one, &li).await?;
    // Go's provisionee posts its LKS server half and the client half sealed to its own
    // encryption key (`pushLKSServerHalf`, before `key/multi`); we do it once on the chain.
    super::add_device::post_stored_lks(&store, &li).await;
    open_session(events, store, li).await
}

/// Right before `key/multi`: our staged device is still the vault's pending one; record that
/// it is being sent (from here on it may be on the chain).
async fn mark_posted(store: &Arc<Store>, one: &Provisioning, id: &str) -> Result<()> {
    store
        .update_holding(one.clone(), |d| {
            match d.device.as_mut().filter(|x| x.id == id && x.pending) {
                Some(x) => {
                    let k = x.kex2.get_or_insert_with(Default::default);
                    k.posted = Some(provision::unix_now());
                    Ok(true)
                }
                None => Err(client_err("the vault's pending device changed")),
            }
        })
        .await
}

/// What became of a device staged by an interrupted device login.
enum Settled {
    /// It is on our Merkle-anchored chain.
    Added(Box<LoggedIn>),
    /// It never was sent, or can no longer be added: the vault is empty again.
    Discarded,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Added,
    Discard,
    Keep,
}

/// A posted device against our Merkle-anchored chain (`chain_len` links): on it if our signing
/// key is. The other device signed our link for `seqno`: once another link holds that seqno,
/// ours can never be added. Until then the request may still apply (absence at some time
/// proves nothing, however long ago it was sent), so the keys are kept.
fn decide(has_our_key: bool, chain_len: u64, seqno: u64) -> Decision {
    if has_our_key {
        Decision::Added
    } else if chain_len >= seqno {
        Decision::Discard
    } else {
        Decision::Keep
    }
}

/// Finish a device staged by an interrupted device login (caller holds the provisioning lock):
/// log in as it if the other device's link made it to our sigchain; discard it (the vault is
/// left without an account) if it never was sent or can no longer be added; else keep it
/// pending. Its keys are reused, never posted again: only the other device's session could.
pub(super) async fn resume(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
    dev: StoredDevice,
    staged: Kex2Staged,
) -> Result<Arc<Online>> {
    match settle(&store, one, &dev, &staged).await? {
        Settled::Added(li) => {
            let li = *li;
            check_account(&store, &li.user)?;
            provisioned(&store, one, &li).await?;
            super::add_device::post_stored_lks(&store, &li).await;
            open_session(events, store, li).await
        }
        Settled::Discarded => Err(client_err(
            "the device login was interrupted before this computer was added; log in again",
        )),
    }
}

async fn settle(
    store: &Arc<Store>,
    one: &Provisioning,
    dev: &StoredDevice,
    staged: &Kex2Staged,
) -> Result<Settled> {
    if staged.posted.is_none() {
        unstage(store, one, &dev.id, Account0::empty()).await?;
        return Ok(Settled::Discarded);
    }
    let new = provision::NewDevice {
        id: dev.id.clone(),
        name: dev.name.clone(),
        keys: dev.keys()?,
    };
    let uid = store.read(|d| d.uid.clone());
    let pin = pinned_eldest(store, &uid)?;
    let (api, merkle) = (Api::new()?, store.merkle());
    let user = user::load_user(&api, &merkle, UserRef::Uid(&uid), pin.as_ref()).await?;
    match decide(
        user.keys.contains_key(&new.keys.sig.kid()),
        user.link_ids.len() as u64,
        staged.seqno,
    ) {
        Decision::Added => {
            let li = finish_provisioning(&user, &new, merkle, PROVISION_POLLS).await?;
            return Ok(Settled::Added(Box::new(li)));
        }
        Decision::Discard => {
            unstage(store, one, &dev.id, Account0::empty()).await?;
            return Ok(Settled::Discarded);
        }
        Decision::Keep => {}
    }
    Err(client_err(
        "Keybase does not show this computer on your account yet. Your other device may still add it; the keys are kept until the account shows it, or shows it can no longer be added.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_vault(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kbcore-kex2-{tag}-{}", std::process::id()));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        drop(Vault::create_with(&path, "password1", &VaultState::default(), fast).unwrap());
        (dir, path)
    }

    fn store_of(c: &Client) -> Arc<Store> {
        match &*c.shared.state.try_lock().unwrap() {
            Lock::Unlocked { store, .. } => store.clone(),
            Lock::Locked => panic!("locked"),
        }
    }

    fn login_in(store: &Arc<Store>, epoch: u64) -> DeviceLogin {
        let (typed, rx) = mpsc::channel(1);
        DeviceLogin(Arc::new(Pending {
            store: Arc::downgrade(store),
            epoch,
            username: "alice".into(),
            uid: "f2eddf4cd8f2c3c4b2d8a7c8fac3d519".into(),
            device: provision::NewDevice::generate("laptop"),
            phrase: Zeroizing::new("abandon ability able about above absent absorb abstract".into()),
            own: Zeroizing::new([1; 32]),
            typed,
            rx: Mutex::new(Some(rx)),
            cancel: watch::channel(false).0,
        }))
    }

    #[test]
    fn a_sent_device_is_dropped_only_when_its_seqno_is_taken() {
        assert_eq!(decide(true, 10, 9), Decision::Added);
        // Not on the chain, and the chain has not reached our seqno: kept, however old.
        assert_eq!(decide(false, 8, 9), Decision::Keep);
        // Another link holds our seqno (or a later one exists): it can never apply.
        assert_eq!(decide(false, 9, 9), Decision::Discard);
        assert_eq!(decide(false, 12, 9), Decision::Discard);
    }

    #[tokio::test]
    async fn a_device_login_runs_only_where_it_started() {
        let (dir, path) = fast_vault("origin");
        let c = Client::new(path);
        c.unlock("password1").await.unwrap();
        let first = store_of(&c);
        let dl = login_in(&first, c.epoch());
        // A paper-only login (or a lock and unlock) in between: refused before touching the vault.
        c.shared.epoch.fetch_add(1, SeqCst);
        let e = c.finish_device_login(&dl).await.unwrap_err();
        assert!(e.to_string().contains("start again"), "{e}");
        // Same epoch, but the vault was logged in meanwhile: refused too.
        let dl = login_in(&first, c.epoch());
        first
            .update(|d| {
                d.username = "bob".into();
                d.paper_phrase = SecretString::new("paper words".into());
                Ok(true)
            })
            .await
            .unwrap();
        let e = c.finish_device_login(&dl).await.unwrap_err();
        assert!(e.to_string().contains("already logged in"), "{e}");
        assert_eq!(first.read(|d| d.paper_phrase.expose().to_string()), "paper words");
        c.lock().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_unsent_staged_device_is_discarded() {
        let (dir, path) = fast_vault("discard");
        let c = Client::new(path);
        c.unlock("password1").await.unwrap();
        let store = store_of(&c);
        let dev = provision::NewDevice::generate("laptop");
        let mut stored = StoredDevice::new(&dev.id, &dev.name, &dev.keys);
        stored.kex2 = Some(Kex2Staged {
            seqno: 9,
            posted: None,
        });
        let staged = stored.clone();
        store
            .update(|d| {
                d.username = "alice".into();
                d.uid = "f2eddf4cd8f2c3c4b2d8a7c8fac3d519".into();
                d.device_id = dev.id.clone();
                d.device = Some(staged);
                Ok(true)
            })
            .await
            .unwrap();
        // A failed or cancelled login discards it at once.
        let one = store.provisioning().await.unwrap();
        let e = c.abandoned(&store, &one, &dev.id, client_err("cancelled")).await;
        assert_eq!(e.to_string(), client_err("cancelled").to_string());
        assert!(store.read(empty));
        // On the next start, too (no network needed).
        let staged = stored.clone();
        store
            .update(|d| {
                d.username = "alice".into();
                d.device = Some(staged);
                Ok(true)
            })
            .await
            .unwrap();
        let k = stored.kex2.clone().unwrap();
        let ev = broadcast::channel(4).0;
        let e = resume(ev, store.clone(), &one, stored.clone(), k).await.err().unwrap();
        assert!(e.to_string().contains("log in again"), "{e}");
        assert!(store.read(empty));
        // A device that may have been sent is kept.
        let mut sent = stored;
        sent.kex2 = Some(Kex2Staged {
            seqno: 9,
            posted: Some(1),
        });
        let keep = sent.clone();
        store
            .update(|d| {
                d.username = "alice".into();
                d.device = Some(keep);
                Ok(true)
            })
            .await
            .unwrap();
        let e = c.abandoned(&store, &one, &dev.id, client_err("cancelled")).await;
        assert!(e.to_string().contains("next start"), "{e}");
        assert_eq!(store.read(|d| d.device.clone()), Some(sent));
        drop(one);
        c.lock().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
