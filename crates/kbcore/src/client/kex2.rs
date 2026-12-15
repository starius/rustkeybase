//! Logging in by device-to-device provisioning (kex2, docs/protocol/kex2.md): one of the
//! account's computers or phones signs this computer in. The new device is staged, posted,
//! checked on our Merkle-anchored sigchain and installed exactly like a paper-key provisioning.

use super::*;
use crate::kex2::provisionee::Provisionee;
use crate::kex2::{self as k, ApiRouter, Channel, Secret, SecretType};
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
        let (store, _, _) = self.current().await?;
        if store.read(|d| d.device.is_some() || !d.paper_phrase.expose().is_empty()) {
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
        let one = store.provisioning().await?;
        self.still_current(epoch)?;
        let rx = dl
            .0
            .rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| client_err("this device login already ran"))?;
        let mut cancel = dl.0.cancel.subscribe();
        let f = run(self.events.clone(), store.clone(), &one, dl.clone(), rx);
        let o = store
            .guard(async {
                tokio::select! {
                    r = f => r,
                    _ = cancel.wait_for(|c| *c) => Err(client_err("cancelled")),
                }
            })
            .await?;
        self.install(&store, epoch, &one, o, |_, _| Ok(())).await
    }
}

fn device_bytes(id: &str) -> Result<[u8; 16]> {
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
    if store.read(|d| d.device.is_some()) {
        return Err(client_err("this vault already has its own device"));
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
    let mut before = None;
    let staged = store
        .update_holding(one.clone(), |d| {
            if d.device.is_some() {
                return Err(client_err(
                    "another provisioning of this vault is in progress",
                ));
            }
            before = Some(Account0::of(d));
            d.username = username;
            d.uid = uid;
            d.device_id = dev.id.clone();
            d.paper_phrase = SecretString::default();
            d.device = Some(StoredDevice::new(&dev.id, &dev.name, &dev.keys));
            Ok(true)
        })
        .await;
    let posted = async {
        staged?;
        still_pending(&store, one, &dev.id).await?;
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
    let before = before.expect("staged");
    if let Err(e) = sent {
        // As for paper-key provisioning: the request may have been committed.
        return match finish_provisioning(&acc.user, dev, store.merkle(), RECONCILE_POLLS).await {
            Ok(li) => installed(events, store, one, li, &acc).await,
            Err(_) if provision::is_rejection(&e) => {
                unstage(&store, one, &dev.id, before).await?;
                Err(e)
            }
            Err(_) => Err(client_err(format!(
                "provisioning may not have completed ({e}); the device keys are kept and it is finished on the next start"
            ))),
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
    open_session(events, store, li).await
}
