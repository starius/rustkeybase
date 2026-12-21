//! Creating an account (docs/protocol/signup.md §2) and paper keys.
//!
//! A sign-up is staged in the vault (device keys, per-user key seed, the random password's
//! stretched stream, LKS server half) before anything is sent, and each request's step is
//! recorded before it goes out; an interrupted sign-up is finished (or, when it provably never
//! made the account ours, discarded) on the next start, like an interrupted provisioning.
//! Secrets are never logged and are wiped from the vault once the account is finished.

use super::*;
use crate::crypto::{PukKeys, random_bytes, secret32};
use crate::passphrase::STREAM_LEN;
use crate::signup as su;
use crate::vault::{SignupStaged, SignupStep, StoredLks};

pub use crate::signup::Availability;

/// How many times `device/update` is tried before giving up for now (Go retries 10 times).
const LKS_TRIES: usize = 3;

/// A paper key's phrase, to be shown once. Wiped from memory on drop; never stored or logged.
pub struct PaperKey {
    device_id: String,
    phrase: Zeroizing<String>,
    name: String,
}

impl PaperKey {
    /// Identifies this exact paper key when confirming that its phrase was saved.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn phrase(&self) -> &str {
        &self.phrase
    }

    /// Its public label (the first two words), the paper device's name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl std::fmt::Debug for PaperKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaperKey").finish_non_exhaustive()
    }
}

impl Client {
    /// Whether `username` can be signed up (`user/username_available`); local rules first.
    /// Needs no vault.
    pub async fn username_availability(&self, username: &str) -> Result<Availability> {
        timed("sign-up", async {
            su::availability(&Api::new()?, username.trim()).await
        })
        .await
    }

    /// Create the account `username` with this computer as its first device `device_name`
    /// (and an optional email, as `keybase signup --email`; the GUI sends none), then start
    /// the session. The vault must be empty. An interrupted sign-up is finished on the next
    /// start (see [`Client::finish_pending`]).
    pub async fn signup(
        &self,
        username: &str,
        email: Option<&str>,
        device_name: &str,
    ) -> Result<Account> {
        let username = username.trim();
        su::check_username(username)?;
        let name = provision::check_device_name(device_name.trim())?;
        let email = email.map(str::trim).filter(|e| !e.is_empty());
        if email.is_some_and(|e| !e.contains('@') || e.contains(char::is_whitespace)) {
            return Err(client_err("This email address is not valid."));
        }
        let (store, _, epoch) = self.current().await?;
        let one = store.provisioning().await?;
        self.still_current(epoch)?;
        if !store.read(kex2::empty) {
            return Err(client_err("this vault is already logged in; log out first"));
        }
        let f = start(self.events.clone(), store.clone(), &one, username, email, &name);
        let o = store
            .guard(timed_for("sign-up", PROVISION_TIMEOUT, f))
            .await
            .inspect_err(|e| crate::log::failed(module_path!(), "sign-up", e))?;
        self.install(&store, epoch, &one, o, |_, _| Ok(())).await
    }

    /// Whether this computer's account was created here and its paper key step is not done
    /// yet (confirmed or explicitly skipped): the app shows that step again.
    pub async fn paper_key_prompt(&self) -> Result<bool> {
        let (store, _, _) = self.current().await?;
        Ok(store.read(|d| d.device.as_ref().is_some_and(|x| !x.pending && x.paper_prompt)))
    }

    /// Confirm only the paper key whose phrase was saved. Skipping the sign-up step
    /// (`None`) leaves any previously interrupted attempts unconfirmed.
    pub async fn paper_key_prompt_done(&self, saved: Option<&str>) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store
            .update(|d| {
                if let Some(id) = saved
                    && !d.unconfirmed_paper_keys.remove(id)
                {
                    return Err(client_err("this paper key is not awaiting confirmation"));
                }
                let prompted = d.device.as_mut().is_some_and(|x| std::mem::take(&mut x.paper_prompt));
                Ok(prompted || saved.is_some())
            })
            .await
    }

    /// Add a paper key, check it on our Merkle-anchored chain and return the phrase to
    /// show once. Call [`Self::paper_key_prompt_done`] with its ID after saving it.
    pub async fn create_paper_key(&self) -> Result<PaperKey> {
        let o = self.online().await?;
        o.guard(timed_for("paper key", PROVISION_TIMEOUT, o.paper_key()))
            .await
            .inspect_err(|e| crate::log::failed(module_path!(), "making a paper key", e))
    }
}

fn hex_secret<const N: usize>(s: &SecretString, what: &str) -> Result<Zeroizing<[u8; N]>> {
    let b = Zeroizing::new(hex::decode(s.expose()).unwrap_or_default());
    let mut out = Zeroizing::new([0u8; N]);
    if b.len() != N {
        return Err(client_err(format!("the vault's sign-up {what} is damaged")));
    }
    out.copy_from_slice(&b);
    Ok(out)
}

/// Stage the new account in the empty vault, create it, and finish it.
async fn start(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
    username: &str,
    email: Option<&str>,
    name: &str,
) -> Result<Arc<Online>> {
    let api = Api::new()?;
    match su::availability(&api, username).await? {
        Availability::Available => {}
        Availability::Taken => {
            return Err(client_err(format!(
                "{} Did you mean to log in as {username}?",
                su::USERNAME_TAKEN
            )));
        }
        Availability::Unavailable(m) => return Err(client_err(m)),
    }
    let pw = blocking(su::random_password).await?;
    let dev = provision::NewDevice::generate(name);
    let mut stored = StoredDevice::new(&dev.id, &dev.name, &dev.keys);
    let (seed, half) = (
        Zeroizing::new(random_bytes::<32>()),
        Zeroizing::new(random_bytes::<32>()),
    );
    stored.signup = Some(SignupStaged {
        step: SignupStep::Staged,
        salt: hex::encode(pw.salt),
        stream: SecretString::new(hex::encode(pw.stream.as_ref())),
        puk_seed: SecretString::new(hex::encode(seed.as_ref())),
        lks_server_half: SecretString::new(hex::encode(half.as_ref())),
        email: email.map(|e| SecretString::new(e.to_string())),
        ppgen: 0,
    });
    let uid = user::uid_from_username(username);
    store
        .update_holding(one.clone(), |d| {
            if !kex2::empty(d) {
                return Err(client_err("this vault was logged in meanwhile"));
            }
            d.username = username.to_string();
            d.uid = uid;
            d.device_id = dev.id.clone();
            d.device = Some(stored);
            Ok(true)
        })
        .await?;
    let joined = match join(&store, one, &api, &dev.id, username).await {
        Ok(j) => j,
        Err(e) => return Err(join_failed(&store, one, &dev.id, e, false).await),
    };
    complete(events, store, one, Some(joined)).await
}

/// A failed `POST signup`: if it certainly made no account (never sent, or refused by the
/// server), the vault is emptied again; otherwise the sign-up stays pending.
///
/// A refusal of the first `POST signup` means it made nothing. A refusal of a retry does not:
/// the earlier request may have created the account after we last looked ("username taken"
/// by ourselves), so the keys are kept and the next attempt looks the account up again (its
/// salt tells whether it is ours).
async fn join_failed(store: &Arc<Store>, one: &Provisioning, id: &str, e: Error, retry: bool) -> Error {
    let step = store.read(|d| d.device.as_ref().and_then(|x| x.signup.as_ref()).map(|s| s.step));
    if retry && step != Some(SignupStep::Staged) && provision::is_rejection(&e) {
        return client_err(format!(
            "Keybase refused to create the account again ({}); an earlier attempt may have created it, so this computer keeps its keys and checks again when you retry",
            su::refusal(e)
        ));
    }
    if step == Some(SignupStep::Staged) || provision::is_rejection(&e) {
        if let Err(e2) = unstage(store, one, id, Account0::empty()).await {
            crate::log::failed(module_path!(), "discarding a sign-up", &e2);
        }
        return su::refusal(e);
    }
    client_err(format!(
        "the account may have been created, but Keybase did not answer ({e}); this computer keeps its keys and finishes it when you retry"
    ))
}

/// Get an invitation, record that the account may exist from now on, and `POST signup`.
async fn join(
    store: &Arc<Store>,
    one: &Provisioning,
    api: &Api,
    id: &str,
    username: &str,
) -> Result<su::Joined> {
    let st = staged(store, id)?;
    let salt: [u8; 16] = hex::decode(&st.salt)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| client_err("the vault's sign-up salt is damaged"))?;
    let stream = hex_secret::<STREAM_LEN>(&st.stream, "password")?;
    let invitation = su::invitation(api).await?;
    set_step(store, one, id, SignupStep::Joined, None).await?;
    let email = st.email.as_ref().map(|e| e.expose().to_string());
    let j = su::join(api, username, email.as_deref(), &invitation, &salt, &stream).await?;
    set_step(store, one, id, SignupStep::Joined, Some(j.ppgen)).await?;
    Ok(j)
}

/// The vault's staged sign-up of device `id`.
fn staged(store: &Store, id: &str) -> Result<SignupStaged> {
    store
        .read(|d| {
            d.device
                .as_ref()
                .filter(|x| x.id == id && x.pending)
                .and_then(|x| x.signup.clone())
        })
        .ok_or_else(|| client_err("the vault's pending sign-up changed"))
}

/// Record the sign-up's step (never going back) and the passphrase generation, if known.
async fn set_step(
    store: &Arc<Store>,
    one: &Provisioning,
    id: &str,
    step: SignupStep,
    ppgen: Option<i64>,
) -> Result<()> {
    store
        .update_holding(one.clone(), |d| {
            let s = d
                .device
                .as_mut()
                .filter(|x| x.id == id && x.pending)
                .and_then(|x| x.signup.as_mut())
                .ok_or_else(|| client_err("the vault's pending sign-up changed"))?;
            s.step = s.step.max(step);
            if let Some(g) = ppgen {
                s.ppgen = g;
            }
            Ok(true)
        })
        .await
}

/// What our Merkle-anchored chain says about the staged device.
enum Chain {
    /// Our device is on it (eldest = our signing key).
    Ours(Box<User>),
    /// Another link holds seqno 1: our keys can never be added.
    Foreign,
    /// No links, or it could not be loaded.
    Unknown,
}

async fn chain(api: &Api, merkle: &Merkle, uid: &str, dev: &provision::NewDevice) -> Chain {
    match user::load_user(api, merkle, UserRef::Uid(uid), None).await {
        Ok(u) if ours(&u, dev) => Chain::Ours(Box::new(u)),
        Ok(u) if !u.link_ids.is_empty() && !u.keys.contains_key(&dev.keys.sig.kid()) => {
            Chain::Foreign
        }
        _ => Chain::Unknown,
    }
}

/// `u` is the account our staged device founded: its eldest key and an active device.
fn ours(u: &User, dev: &provision::NewDevice) -> bool {
    u.eldest.as_ref() == Some(&dev.keys.sig.kid())
        && provision::device_is_active(u, &dev.id, &dev.keys)
}

/// Finish a pending sign-up (caller holds the provisioning lock), started now (`joined`) or
/// interrupted earlier. See docs/protocol/signup.md §2.2.
async fn complete(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
    joined: Option<su::Joined>,
) -> Result<Arc<Online>> {
    let (username, uid, stored) = store.read(|d| (d.username.clone(), d.uid.clone(), d.device.clone()));
    let stored = stored
        .filter(|x| x.pending)
        .ok_or_else(|| client_err("the vault has no pending sign-up"))?;
    let id = stored.id.clone();
    let st = staged(&store, &id)?;
    let dev = provision::NewDevice {
        id: id.clone(),
        name: stored.name.clone(),
        keys: stored.keys()?,
    };
    if st.step == SignupStep::Staged {
        unstage(&store, one, &id, Account0::empty()).await?;
        return Err(client_err(
            "the sign-up was interrupted before the account was created; please start again",
        ));
    }
    let (api, merkle) = (Api::new()?, store.merkle());
    let mut user = match chain(&api, &merkle, &uid, &dev).await {
        Chain::Ours(u) => Some(*u),
        Chain::Foreign => {
            // Anchored proof that the name's chain is not ours: our keys can never be added.
            unstage(&store, one, &id, Account0::empty()).await?;
            return Err(client_err(format!(
                "the username {username} belongs to another account; please start again"
            )));
        }
        _ => None,
    };
    if user.is_none() {
        let session = match joined {
            Some(j) => api.with_token(j.token, j.csrf),
            None => session(&store, one, &api, &id, &username, &uid, &st).await?,
        };
        user = Some(post_keys(&store, one, &api, &session, &merkle, &username, &uid, &dev).await?);
    }
    let user = user.expect("loaded");
    if user.uid != uid || !ours(&user, &dev) {
        return Err(client_err("the new account's sigchain is not as we made it"));
    }
    finish(events, store, one, dev, user).await
}

/// A session for the new account without keys on its chain: log in with the stored password
/// stream, or create the account if it does not exist yet (step `Joined` only).
async fn session(
    store: &Arc<Store>,
    one: &Provisioning,
    api: &Api,
    id: &str,
    username: &str,
    uid: &str,
    st: &SignupStaged,
) -> Result<Api> {
    let ours = hex::decode(&st.salt).unwrap_or_default();
    match su::account_salt(api, username).await? {
        None if st.step == SignupStep::Joined => {
            let j = match join(store, one, api, id, username).await {
                Ok(j) => j,
                Err(e) => return Err(join_failed(store, one, id, e, true).await),
            };
            Ok(api.with_token(j.token, j.csrf))
        }
        // Unanchored: the keys may be on their way; nothing is discarded.
        None => Err(client_err(
            "Keybase does not show the new account yet; this computer keeps its keys, retry later",
        )),
        Some(salt) if salt != ours => {
            if st.step == SignupStep::Joined {
                // None of our keys was ever sent.
                unstage(store, one, id, Account0::empty()).await?;
                return Err(client_err(format!(
                    "the username {username} was taken by someone else; please start again"
                )));
            }
            Err(client_err(
                "Keybase shows the new account with another password; this computer keeps its keys, retry later",
            ))
        }
        Some(_) => {
            let stream = hex_secret::<STREAM_LEN>(&st.stream, "password")?;
            let l = crate::passphrase::login_with_stream(api, username, uid, &stream).await?;
            set_step(store, one, id, SignupStep::Joined, Some(l.lks.generation)).await?;
            Ok(api.with_token(l.token, l.csrf))
        }
    }
}

/// Post the eldest device's keys with the new account's session and wait for them on our
/// Merkle-anchored chain.
#[allow(clippy::too_many_arguments)]
async fn post_keys(
    store: &Arc<Store>,
    one: &Provisioning,
    api: &Api,
    session: &Api,
    merkle: &Merkle,
    username: &str,
    uid: &str,
    dev: &provision::NewDevice,
) -> Result<User> {
    let st = staged(store, &dev.id)?;
    let seed = hex_secret::<32>(&st.puk_seed, "per-user key")?;
    let puk = PukKeys::from_seed(&seed);
    let root = merkle.root(api, crate::merkle::FRESHNESS).await?;
    let post = su::eldest_post(username, dev, &puk, &root, provision::unix_now())?;
    set_step(store, one, &dev.id, SignupStep::KeysSent, None).await?;
    let sent = session
        .post_json("key/multi", &post.body, Auth::Required, &[SC_OK])
        .await;
    let polls = if sent.is_ok() {
        PROVISION_POLLS
    } else {
        RECONCILE_POLLS
    };
    let pin = dev.keys.sig.kid();
    let waited =
        provision::wait_for_link(api, merkle, uid, Some(&pin), 3, &post.link_ids[2], polls).await;
    match (waited, sent) {
        (Ok(u), _) => Ok(u),
        // An earlier attempt's links may be the ones there.
        (Err(e), sent) => match chain(api, merkle, uid, dev).await {
            Chain::Ours(u) => Ok(*u),
            _ => {
                if let Err(s) = &sent {
                    crate::log::failed(module_path!(), "posting the new account's keys", s);
                }
                Err(client_err(format!(
                    "the new account was created, but its keys are not on its sigchain yet ({}); this computer keeps them and finishes the account when you retry",
                    sent.err().unwrap_or(e)
                )))
            }
        },
    }
}

/// Our device is on our chain: post its local key storage (LKS) as Go does, log in as it,
/// record the account (keeping only the LKS secret) and start the session.
async fn finish(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
    dev: provision::NewDevice,
    user: User,
) -> Result<Arc<Online>> {
    let st = staged(&store, &dev.id)?;
    let stream = hex_secret::<STREAM_LEN>(&st.stream, "password")?;
    let client_half = secret32(&stream[96..]).ok_or_else(|| client_err("bad stream"))?;
    let half = hex_secret::<32>(&st.lks_server_half, "key storage")?;
    let pin = dev.keys.sig.kid();
    let li = login_device_with(&user.uid, &dev.id, dev.keys.clone(), store.merkle(), Some(&pin)).await?;
    // The per-user key the server gives us must be the one we made.
    let seed = hex_secret::<32>(&st.puk_seed, "per-user key")?;
    if li.puks.latest().map(|(g, k)| (g, k.sig.kid())) != Some((1, PukKeys::from_seed(&seed).sig.kid())) {
        return Err(client_err("the new account's per-user key is not the one we made"));
    }
    let ppgen = match st.ppgen {
        g if g >= 1 => g,
        _ => {
            let api = Api::new()?;
            let l = crate::passphrase::login_with_stream(&api, &user.username, &user.uid, &stream).await?;
            l.lks.generation
        }
    };
    set_step(&store, one, &dev.id, SignupStep::LksSent, Some(ppgen)).await?;
    let mut last = None;
    for i in 0..LKS_TRIES {
        if i > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        match su::post_device_lks(&li.api, &dev.id, "desktop", &half, ppgen, &client_half, &dev.keys.dh.kid()).await {
            Ok(()) => {
                last = None;
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    if let Some(e) = last {
        crate::log::failed(module_path!(), "posting the key storage of a new account", &e);
        return Err(client_err(format!(
            "the account and this computer are set up, but Keybase did not take this computer's key storage ({e}); retry to finish"
        )));
    }
    check_account(&store, &li.user)?;
    let lks = StoredLks {
        client_half: SecretString::new(hex::encode(client_half.as_ref())),
        generation: ppgen,
    };
    let id = dev.id.clone();
    store
        .update_holding(one.clone(), |d| {
            pin_user(d, &li.user)?;
            let x = d
                .device
                .as_mut()
                .filter(|x| x.id == id && x.pending)
                .ok_or_else(|| client_err("the vault's device changed"))?;
            x.pending = false;
            // A sign-up asks for its paper key until that step is confirmed or skipped.
            x.paper_prompt = x.signup.is_some();
            x.signup = None;
            x.kex2 = None;
            x.lks = Some(lks);
            d.username = li.user.username.clone();
            d.device_id = id;
            d.paper_phrase = SecretString::default();
            Ok(true)
        })
        .await?;
    open_session(events, store, li).await
}

/// Finish a sign-up interrupted earlier (caller holds the provisioning lock).
pub(super) async fn resume(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
) -> Result<Arc<Online>> {
    complete(events, store, one, None).await
}

impl Store {
    /// Record the device before publishing it. A timeout, lock or failed refresh can lose
    /// the phrase even though the new paper device will appear on the verified chain.
    async fn stage_paper_key(self: &Arc<Self>, id: &str) -> Result<()> {
        self.update(|d| Ok(d.unconfirmed_paper_keys.insert(id.to_owned()))).await
    }

    pub(super) fn mark_unconfirmed_paper_keys(&self, list: &mut [crate::devices::DeviceEntry]) {
        self.read(|d| {
            for entry in list {
                entry.unconfirmed = entry.typ == "backup" && d.unconfirmed_paper_keys.contains(&entry.id);
            }
        });
    }
}

impl Online {
    /// `PaperKeyPrimary`: make a phrase, post its LKS record and its keys (signed by this
    /// device, with our per-user key boxed for it) under the publication fence, and wait for
    /// it on our Merkle-anchored chain.
    async fn paper_key(&self) -> Result<PaperKey> {
        let _keys = self.publish_fence().await?;
        let lks = self.approver().await?;
        let me = self.me();
        let user = me.user.clone();
        let paper = blocking(move || su::NewPaperKey::generate(&user)).await?;
        let root = self.merkle.root(&self.api, crate::merkle::FRESHNESS).await?;
        let (_, body) = su::paper_post(&me.user, &me.puks, &self.keys, &paper.device, &root, provision::unix_now())?;
        let enc = paper.device.keys.dh.kid();
        su::post_device_lks(&self.api, &paper.device.id, "backup", &[0; 32], lks.generation, &lks.client_half, &enc).await?;
        drop(lks);
        self.store.stage_paper_key(&paper.device.id).await?;
        let sent = self.api.post_json("key/multi", &body, Auth::Required, &[SC_OK]).await;
        let polls = if sent.is_ok() { PROVISION_POLLS } else { RECONCILE_POLLS };
        let pin = me.user.eldest.clone();
        let name = paper.device.name.clone();
        let waited = provision::wait_for_device(
            &self.api,
            &self.merkle,
            &me.user.uid,
            pin.as_ref(),
            &paper.device.id,
            &paper.device.keys,
            polls,
        )
        .await;
        let u = match (waited, sent) {
            (Ok(u), _) => u,
            (Err(_), Err(e)) if provision::is_rejection(&e) => return Err(e),
            (Err(e), sent) => {
                return Err(client_err(format!(
                    "the paper key may not have been added ({}). Its phrase is not shown: if a paper key named \"{name}\" appears in your devices, revoke it.",
                    sent.err().unwrap_or(e)
                )));
            }
        };
        self.pin_verified_user(&u).await?;
        self.reload_me().await?;
        Ok(PaperKey {
            device_id: paper.device.id,
            phrase: paper.phrase,
            name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_vault(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kbcore-signup-{tag}-{}", std::process::id()));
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

    #[tokio::test]
    async fn interrupted_paper_keys_never_authorize_logout_even_after_skipping_and_reopening() {
        use crate::devices::{DeviceEntry, LogoutSafety, logout_safety};
        let (dir, path) = fast_vault("unconfirmed-paper");
        let c = Client::new(path);
        c.unlock("password1").await.unwrap();
        let store = store_of(&c);
        store.update(|d| {
            d.device = Some(StoredDevice { id: "desktop".into(), paper_prompt: true, ..Default::default() });
            Ok(true)
        }).await.unwrap();

        // The post succeeded but the following reload failed. The verified chain on
        // the next launch includes that backup even though no phrase was displayed.
        store.stage_paper_key("interrupted").await.unwrap();
        c.lock().await;
        c.unlock("password1").await.unwrap();
        assert!(c.paper_key_prompt().await.unwrap());
        c.paper_key_prompt_done(None).await.unwrap();
        assert!(!c.paper_key_prompt().await.unwrap());
        let safety = |ids: &[&str]| {
            let mut list: Vec<_> = ids.iter().map(|&id| DeviceEntry {
                id: id.into(), name: "same public label".into(), typ: "backup".into(),
                active: true, unconfirmed: false, revocation_pending: false,
                added: 0, revoked: None, last_used: None, current: false,
            }).collect();
            store_of(&c).mark_unconfirmed_paper_keys(&mut list);
            logout_safety(&list, None)
        };
        assert_eq!(safety(&["interrupted"]), LogoutSafety::Blocked);
        // A second attempt gets as far as the display. Only saving that exact key
        // changes the decision, and revoking it blocks sign-out again.
        store_of(&c).stage_paper_key("shown").await.unwrap();
        assert!(c.paper_key_prompt_done(Some("unrelated")).await.is_err());
        assert_eq!(safety(&["interrupted", "shown"]), LogoutSafety::Blocked);
        c.paper_key_prompt_done(Some("shown")).await.unwrap();
        c.lock().await;
        c.unlock("password1").await.unwrap();
        assert!(safety(&["interrupted", "shown"]).allows(Some("shown")));
        assert!(!safety(&["interrupted", "shown"]).allows(None));
        assert_eq!(safety(&["interrupted"]), LogoutSafety::Blocked);
        assert!(safety(&["interrupted", "existing"]).allows(Some("existing")));
        assert!(!safety(&["interrupted", "existing"]).allows(None));
        assert!(store_of(&c).read(|d| d.paper_phrase.expose().is_empty()));
        c.lock().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    async fn stage(store: &Arc<Store>, step: SignupStep) -> StoredDevice {
        let dev = provision::NewDevice::generate("laptop");
        let mut stored = StoredDevice::new(&dev.id, &dev.name, &dev.keys);
        stored.signup = Some(SignupStaged {
            step,
            salt: hex::encode([7u8; 16]),
            stream: SecretString::new(hex::encode([8u8; STREAM_LEN])),
            puk_seed: SecretString::new(hex::encode([9u8; 32])),
            lks_server_half: SecretString::new(hex::encode([10u8; 32])),
            email: None,
            ppgen: 0,
        });
        let s = stored.clone();
        store
            .update(|d| {
                d.username = "rkbtest_unit".into();
                d.uid = user::uid_from_username("rkbtest_unit");
                d.device_id = s.id.clone();
                d.device = Some(s);
                Ok(true)
            })
            .await
            .unwrap();
        stored
    }

    fn api_err(code: i64, http: u16) -> Error {
        Error::Api {
            endpoint: "signup".into(),
            status: crate::error::ApiStatus {
                code,
                http,
                desc: "x".into(),
                ..Default::default()
            },
        }
    }

    /// A sign-up that never sent `POST signup` is discarded on the next start; one the server
    /// refused is discarded at once (with the official words); one that may have reached the
    /// server keeps its keys; steps never go back.
    #[tokio::test]
    async fn pending_signups_are_kept_unless_provably_not_made() {
        let (dir, path) = fast_vault("staged");
        let c = Client::new(path);
        c.unlock("password1").await.unwrap();
        let store = store_of(&c);
        let one = store.provisioning().await.unwrap();

        stage(&store, SignupStep::Staged).await;
        let ev = broadcast::channel(4).0;
        let e = resume(ev, store.clone(), &one).await.err().unwrap();
        assert!(e.to_string().contains("start again"), "{e}");
        assert!(store.read(kex2::empty));

        // A retry's refusal keeps the keys: the first request may have made the account.
        let d = stage(&store, SignupStep::Joined).await;
        let e = join_failed(&store, &one, &d.id, api_err(701, 200), true).await;
        assert!(e.to_string().contains("keeps its keys"), "{e}");
        assert_eq!(store.read(|x| x.device.clone()), Some(d.clone()));
        unstage(&store, &one, &d.id, Account0::empty()).await.unwrap();

        let d = stage(&store, SignupStep::Joined).await;
        let e = join_failed(&store, &one, &d.id, api_err(701, 200), false).await;
        assert!(e.to_string().contains("already taken"), "{e}");
        assert!(store.read(kex2::empty));

        let d = stage(&store, SignupStep::Joined).await;
        let e = join_failed(&store, &one, &d.id, api_err(-502, 502), false).await;
        assert!(e.to_string().contains("keeps its keys"), "{e}");
        assert_eq!(store.read(|x| x.device.clone()), Some(d.clone()));

        set_step(&store, &one, &d.id, SignupStep::LksSent, Some(1)).await.unwrap();
        set_step(&store, &one, &d.id, SignupStep::Joined, None).await.unwrap();
        let s = staged(&store, &d.id).unwrap();
        assert_eq!((s.step, s.ppgen), (SignupStep::LksSent, 1));
        drop(one);
        c.lock().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
