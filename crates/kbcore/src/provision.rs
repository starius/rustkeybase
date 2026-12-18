//! Provisioning a new device with a paper key (auth-keys.md §3.3), as Go's
//! `PaperProvisionEngine` -> `DeviceWrap` -> `DeviceKeygen.Push` does:
//!
//! 1. Fresh random Ed25519 (signing) and Curve25519 (encryption) keys and a new device id.
//! 2. Two v1 sigchain links built by `Delegator`: a `sibkey` link signed by the paper key, carrying
//!    the new signing key's reverse signature, and a `subkey` link signed by the new signing key.
//! 3. The latest per-user-key seed boxed for the new encryption key, sent by the paper key.
//! 4. All in one `key/multi` POST, authenticated by the paper key's NIST session.
//!
//! Not done (Go-local or not needed for chat): `device/update` with the LKS server half (the
//! Go client's local key storage; our keys live in the vault), and device ephemeral keys (Go makes
//! them lazily in the background for exploding messages; that is F6).

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{DeviceKeys, Kid, NaclEncryptionInfo, NaclSigInfo, random_bytes};
use crate::error::{Error, Result};
use crate::merkle::{FRESHNESS, Merkle, Root};
use crate::puk::PukRing;
use crate::user::{self, User, UserRef};
use base64::Engine;
use serde_json::{Value as Json, json};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `libkb.NaclEdDSAExpireIn` / `NaclDHExpireIn`: 16 years.
pub(crate) const KEY_EXPIRE_IN: i64 = 16 * 365 * 24 * 3600;
/// `SCDeviceNameInUse`.
pub const SC_DEVICE_NAME_IN_USE: i64 = 1408;
/// `SCDeviceBadName`.
const SC_DEVICE_BAD_NAME: i64 = 1404;
/// `SCInputError`.
const SC_INPUT_ERROR: i64 = 100;
/// What the official client says about device names (`CheckDeviceName.Hint`).
pub const DEVICE_NAME_HINT: &str = "Device names must be between 3 and 64 characters long; use a-Z, 0-9, space, plus, underscore, dash and apostrophe, and must not end with punctuation.";

fn prov_err(m: impl std::fmt::Display) -> Error {
    Error::Login(m.to_string())
}

/// The name the official desktop client suggests (`defaultDevicename`).
pub fn default_device_name() -> &'static str {
    match std::env::consts::OS {
        "macos" => "Mac Device",
        "windows" => "Windows Device",
        "linux" => "Linux Device",
        _ => "Home Computer",
    }
}

/// `normalizeDeviceName`: ASCII letters and digits only, lowercased. Two names that normalize
/// alike are the same name.
pub fn normalize_device_name(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// `libkb.CheckDeviceName`: checks the name as typed, and returns it with typographic dashes and
/// quotes replaced (`Transform`).
pub fn check_device_name(s: &str) -> Result<String> {
    const EXTRA: &[char] = &[' ', '_', '\'', '+', '-', '‘', '’', '—', '–'];
    let n = normalize_device_name(s).len();
    let name = s.replace(['—', '–'], "-").replace(['‘', '’'], "'");
    // deviceRE: ^[a-zA-Z0-9][ _'a-zA-Z0-9+‘’—–-]*$
    let good = s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || EXTRA.contains(&c));
    // badDeviceRE: "  " | [ '_-]$ | ['_-][ ]?['_-]
    let punct = |c: char| matches!(c, '\'' | '_' | '-');
    // Validate the name we will actually store and send. Smart punctuation must not
    // bypass trailing/adjacent punctuation rules before becoming ASCII punctuation.
    let cs: Vec<char> = name.chars().collect();
    let bad = name.contains("  ")
        || cs.last().is_some_and(|&c| c == ' ' || punct(c))
        || cs.windows(2).any(|w| punct(w[0]) && punct(w[1]))
        || cs
            .windows(3)
            .any(|w| punct(w[0]) && w[1] == ' ' && punct(w[2]));
    if !(3..=64).contains(&n) || !good || bad {
        return Err(prov_err(DEVICE_NAME_HINT));
    }
    Ok(name)
}

/// The existing device name `name` collides with, if any (any device of the current subchain,
/// revoked ones and paper keys included, as `AllDeviceNames`).
pub fn name_in_use<'a>(user: &'a User, name: &str) -> Option<&'a str> {
    let n = normalize_device_name(name);
    user.devices
        .values()
        .map(|d| d.name.as_str())
        .find(|d| !d.is_empty() && normalize_device_name(d) == n)
}

/// Check `name` (as typed) for `user`: valid, and not used by any of the user's devices. Also
/// asks the server (`device/check_name`), which knows the names of earlier incarnations too.
/// Returns the name to use.
pub async fn check_new_device_name(api: &Api, user: &User, name: &str) -> Result<String> {
    let name = check_device_name(name.trim())?;
    if let Some(d) = name_in_use(user, &name) {
        let as_ = if d == name {
            String::new()
        } else {
            format!(" as {d:?}")
        };
        return Err(prov_err(format!(
            "You've already used this device name{as_}. For security reasons, pick another name."
        )));
    }
    let r = api
        .get_json(
            "device/check_name",
            &[("username", &user.username), ("devicename", &name)],
            Auth::None,
            &[
                SC_OK,
                SC_DEVICE_NAME_IN_USE,
                SC_DEVICE_BAD_NAME,
                SC_INPUT_ERROR,
            ],
        )
        .await?;
    match r["status"]["code"].as_i64() {
        Some(SC_OK) => Ok(name),
        Some(SC_DEVICE_NAME_IN_USE) => Err(prov_err(
            "You've already used this device name. For security reasons, pick another name.",
        )),
        _ => Err(prov_err(DEVICE_NAME_HINT)),
    }
}

/// `NewDeviceID`: 15 random bytes and the suffix 0x18, hex.
pub fn new_device_id() -> String {
    let mut b = random_bytes::<16>();
    b[15] = 0x18;
    hex::encode(b)
}

/// A device about to be provisioned (desktop).
#[derive(Clone)]
pub struct NewDevice {
    pub id: String,
    pub name: String,
    pub keys: DeviceKeys,
}

impl NewDevice {
    pub fn generate(name: &str) -> NewDevice {
        NewDevice {
            id: new_device_id(),
            name: name.into(),
            keys: DeviceKeys::generate(),
        }
    }
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Serialize like Go's `jsonw.Marshal` (encoding/json): sorted keys, no whitespace. Go also
/// escapes `<`, `>`, `&`, U+2028 and U+2029, which serde_json does not; none can occur in what we
/// sign (hex, base64, validated usernames and device names), and we refuse to sign if they do.
pub(crate) fn go_json(j: &Json) -> Result<String> {
    let s = serde_json::to_string(j)?;
    if s.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        return Err(prov_err("refusing to sign JSON that Go would escape"));
    }
    Ok(s)
}

/// The fields common to both links (`ProofMetadata.ToJSON2` + `KeyProof2`).
pub(crate) struct LinkArgs<'a> {
    pub user: &'a User,
    pub eldest: &'a Kid,
    pub root: &'a Root,
    pub ctime: i64,
}

impl LinkArgs<'_> {
    /// A v1 link body; a null `device` is left out.
    pub(crate) fn link(
        &self,
        typ: &str,
        signer: &Kid,
        seqno: u64,
        prev: &[u8; 32],
        section: Json,
        device: Json,
    ) -> Json {
        let mut j = json!({
            "body": {
                "device": device,
                "key": {
                    "eldest_kid": self.eldest.to_hex(),
                    "host": "keybase.io",
                    "kid": signer.to_hex(),
                    "uid": self.user.uid,
                    "username": self.user.username,
                },
                "merkle_root": {
                    "ctime": self.root.ctime,
                    "hash": hex::encode(self.root.root_hash),
                    "hash_meta": hex::encode(self.root.hash_meta),
                    "seqno": self.root.seqno,
                },
                typ: section,
                "type": typ,
                "version": 1,
            },
            "client": {"name": crate::CLIENT_NAME, "version": crate::version()},
            "ctime": self.ctime,
            "expire_in": KEY_EXPIRE_IN,
            "prev": hex::encode(prev),
            "seqno": seqno,
            "tag": "signature",
        });
        if j["body"]["device"].is_null()
            && let Some(b) = j["body"].as_object_mut()
        {
            b.remove("device");
        }
        j
    }
}

/// One signed link ready for `key/multi`.
pub struct SignedLink {
    pub payload: String,
    pub link_id: [u8; 32],
    pub seqno: u64,
    pub(crate) sig: NaclSigInfo,
    typ: &'static str,
    public_key: Kid,
    eldest: Kid,
}

impl SignedLink {
    pub(crate) fn new(
        payload: String,
        signer: &crate::crypto::SigningKey,
        seqno: u64,
        typ: &'static str,
        public_key: Kid,
        eldest: &Kid,
    ) -> SignedLink {
        SignedLink {
            link_id: crate::crypto::sha256(payload.as_bytes()),
            sig: signer.sign_info_v0(payload.as_bytes()),
            payload,
            seqno,
            typ,
            public_key,
            eldest: eldest.clone(),
        }
    }

    /// A link signed elsewhere (kex2: the provisioner's signature over our sibkey link).
    pub(crate) fn from_signature(
        payload: String,
        sig: NaclSigInfo,
        seqno: u64,
        typ: &'static str,
        public_key: Kid,
        eldest: &Kid,
    ) -> SignedLink {
        SignedLink {
            link_id: crate::crypto::sha256(payload.as_bytes()),
            sig,
            payload,
            seqno,
            typ,
            public_key,
            eldest: eldest.clone(),
        }
    }

    /// The `sigs[]` item (`Delegator.post` args, flattened to strings). An eldest link has no
    /// `eldest_kid` but `is_primary` and `new_eldest` instead.
    pub(crate) fn arg(&self) -> Json {
        let id = self.sig.sig_id_base(true);
        let mut a = json!({
            "is_remote_proof": "0",
            "public_key": self.public_key.to_hex(),
            "sig": self.sig.to_armored(),
            "sig_id_base": hex::encode(id),
            "sig_id_short": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&id[..27]),
            "signing_kid": self.sig.kid.to_hex(),
            "type": self.typ,
        });
        if self.typ == "eldest" {
            a["is_primary"] = json!("1");
            a["new_eldest"] = json!("1");
        } else {
            a["eldest_kid"] = json!(self.eldest.to_hex());
        }
        a
    }
}

/// A signed `per_user_key` link (`PerUserKeyProofReverseSigned`): the `sigs[]` item, the link
/// id and the payload. `link` is the link body built by [`LinkArgs::link`] with
/// `reverse_sig: null`; the reverse signature is by the new per-user signing key.
pub(crate) fn sign_puk_link(
    mut link: Json,
    signer: &crate::crypto::SigningKey,
    puk: &crate::crypto::PukKeys,
) -> Result<(Json, [u8; 32])> {
    let reverse = puk.sig.sign_info_v0(go_json(&link)?.as_bytes());
    link["body"]["per_user_key"]["reverse_sig"] = json!(reverse.to_armored());
    let payload = go_json(&link)?;
    let id = crate::crypto::sha256(payload.as_bytes());
    let item = json!({
        "sig": signer.sign_info_v0(payload.as_bytes()).to_armored(),
        "signing_kid": signer.kid().to_hex(),
        "type": "per_user_key",
        "public_keys": {
            "signing": puk.sig.kid().to_hex(),
            "encryption": puk.dh.kid().to_hex(),
        },
    });
    Ok((item, id))
}

/// The `per_user_key` section of a link (`PerUserKeyProof`), reverse signature still null.
pub(crate) fn puk_section(generation: u32, puk: &crate::crypto::PukKeys) -> Json {
    json!({
        "encryption_kid": puk.dh.kid().to_hex(),
        "generation": generation,
        "reverse_sig": null,
        "signing_kid": puk.sig.kid().to_hex(),
    })
}

/// Build the sibkey link (signed by `paper`, with the new signing key's reverse signature) and
/// the subkey link (signed by the new signing key) that delegate `dev` after `user`'s chain tail.
pub fn delegation_links(
    user: &User,
    paper: &DeviceKeys,
    dev: &NewDevice,
    root: &Root,
    ctime: i64,
) -> Result<[SignedLink; 2]> {
    delegation_links_typed(user, paper, dev, "desktop", root, ctime)
}

/// [`delegation_links`] for a device of type `typ` (`desktop`, or `backup` for a paper key),
/// signed by `paper` (any active device of the user).
pub(crate) fn delegation_links_typed(
    user: &User,
    paper: &DeviceKeys,
    dev: &NewDevice,
    typ: &str,
    root: &Root,
    ctime: i64,
) -> Result<[SignedLink; 2]> {
    let eldest = user
        .eldest
        .as_ref()
        .ok_or_else(|| prov_err("the account has no current sigchain (reset?)"))?;
    let (tail_seqno, tail_id) = user
        .tail
        .ok_or_else(|| prov_err("the account has an empty sigchain"))?;
    let a = LinkArgs {
        user,
        eldest,
        root,
        ctime,
    };
    let (sig_kid, enc_kid) = (dev.keys.sig.kid(), dev.keys.dh.kid());
    let device = |kid: &Kid, sibkey: bool| {
        let mut d = json!({"id": dev.id, "kid": kid.to_hex(), "status": 1});
        if sibkey {
            d["name"] = json!(dev.name);
            d["type"] = json!(typ);
        }
        d
    };

    // Sibkey: first signed by the new key with reverse_sig null, then by the paper key.
    let seqno = tail_seqno + 1;
    let paper_kid = paper.sig.kid();
    let mut sib = a.link(
        "sibkey",
        &paper_kid,
        seqno,
        &tail_id,
        json!({"kid": sig_kid.to_hex(), "reverse_sig": null}),
        device(&sig_kid, true),
    );
    let reverse = dev.keys.sig.sign_info_v0(go_json(&sib)?.as_bytes());
    sib["body"]["sibkey"]["reverse_sig"] = json!(reverse.to_armored());
    let sib = SignedLink::new(
        go_json(&sib)?,
        &paper.sig,
        seqno,
        "sibkey",
        sig_kid.clone(),
        eldest,
    );

    let sub = a.link(
        "subkey",
        &sig_kid,
        seqno + 1,
        &sib.link_id,
        json!({"kid": enc_kid.to_hex(), "parent_kid": sig_kid.to_hex()}),
        device(&enc_kid, false),
    );
    let sub = SignedLink::new(
        go_json(&sub)?,
        &dev.keys.sig,
        seqno + 1,
        "subkey",
        enc_kid,
        eldest,
    );
    Ok([sib, sub])
}

/// The `per_user_key` section: the latest PUK seed boxed for the new device by the paper key
/// (`PrepareBoxForNewDevice`). `None` if the user has no per-user keys (Go boxes nothing then).
/// The recipient is our own freshly loaded (Merkle-anchored) self, checked by
/// [`user::box_recipient`] like any other recipient of a key box.
pub fn puk_box(
    user: &User,
    puks: &PukRing,
    paper: &DeviceKeys,
    dev: &NewDevice,
) -> Result<Option<Json>> {
    let receiver = dev.keys.dh.kid();
    Ok(new_device_puk_box(user, puks, &paper.dh, &receiver)?.map(|(generation, b)| {
        json!({
            "boxes": [{"box": b, "generation": generation, "receiver_kid": receiver.to_hex()}],
            "generation": generation,
        })
    }))
}

/// `PrepareBoxForNewDevice`: our latest per-user key seed (which must be the sigchain's latest
/// generation) boxed by `sender` for the encryption key `receiver`, with its generation.
/// `None` if the user has no per-user keys.
pub(crate) fn new_device_puk_box(
    user: &User,
    puks: &PukRing,
    sender: &crate::crypto::DhKey,
    receiver: &Kid,
) -> Result<Option<(u32, String)>> {
    if user.puks.is_empty() {
        return Ok(None);
    }
    let uv = format!("{}%{}", user.uid, user.subchain_start);
    let want = user::box_recipient(user, &uv)?;
    let (generation, keys) = puks
        .latest()
        .ok_or_else(|| prov_err("per-user keys are not loaded"))?;
    if generation != want.generation
        || keys.sig.kid() != want.sig_kid
        || keys.dh.kid() != want.enc_kid
    {
        return Err(prov_err(
            "our per-user key secrets are not the sigchain's latest generation",
        ));
    }
    let b = NaclEncryptionInfo::seal(keys.seed.as_ref(), sender, receiver)?;
    Ok(Some((generation, b.to_armored())))
}

/// The `key/multi` body (`DelegatorAggregator`).
pub fn key_multi_body(links: &[SignedLink], puk: Option<Json>) -> Json {
    let mut body = json!({"sigs": links.iter().map(SignedLink::arg).collect::<Vec<_>>()});
    if let Some(p) = puk {
        body["per_user_key"] = p;
    }
    body
}

/// A delegation of a new device, built and signed but not sent.
pub struct Prepared {
    pub links: [SignedLink; 2],
    body: Json,
}

/// Build the delegation of `dev` (nothing is sent). `api` must be authenticated as the paper
/// key, `user` and `puks` must be the freshly loaded, Merkle-anchored self as seen by that paper
/// key.
pub async fn prepare_device(
    api: &Api,
    merkle: &Merkle,
    user: &User,
    puks: &PukRing,
    paper: &DeviceKeys,
    dev: &NewDevice,
) -> Result<Prepared> {
    if !user.is_active_sibkey(&paper.sig.kid()) {
        return Err(prov_err(
            "the paper key is not an active key of this account",
        ));
    }
    if user.keys.contains_key(&dev.keys.sig.kid()) || user.devices.contains_key(&dev.id) {
        return Err(prov_err("this device is already on the sigchain"));
    }
    let root = merkle.root(api, FRESHNESS).await?;
    let links = delegation_links(user, paper, dev, &root, unix_now())?;
    let body = key_multi_body(&links, puk_box(user, puks, paper, dev)?);
    Ok(Prepared { links, body })
}

/// Send a prepared delegation (`key/multi`). On error, only [`is_rejection`] means the server
/// certainly did not take it; anything else may have been committed.
pub async fn send_device(api: &Api, p: &Prepared) -> Result<()> {
    api.post_json("key/multi", &p.body, Auth::Required, &[SC_OK])
        .await
        .map(drop)
}

/// The server answered and refused the request (see [`crate::error::ApiStatus::is_rejection`]).
pub fn is_rejection(e: &Error) -> bool {
    matches!(e, Error::Api { status, .. } if status.is_rejection())
}

/// [`prepare_device`], then [`send_device`].
pub async fn post_device(
    api: &Api,
    merkle: &Merkle,
    user: &User,
    puks: &PukRing,
    paper: &DeviceKeys,
    dev: &NewDevice,
) -> Result<[SignedLink; 2]> {
    let p = prepare_device(api, merkle, user, puks, paper, dev).await?;
    send_device(api, &p).await?;
    Ok(p.links)
}

/// Poll our Merkle-anchored sigchain until it shows `dev` as an active device (sibkey and
/// subkey), as `MerkleCheckPostedUserSig` does after posting. Returns the verified user.
pub async fn wait_for_device(
    api: &Api,
    merkle: &Merkle,
    uid: &str,
    pinned_eldest: Option<&Kid>,
    dev_id: &str,
    keys: &DeviceKeys,
    attempts: usize,
) -> Result<User> {
    let mut last_err = None;
    for i in 0..attempts {
        if i > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        merkle.expire();
        match user::load_user(api, merkle, UserRef::Uid(uid), pinned_eldest).await {
            Ok(u) if device_is_active(&u, dev_id, keys) => return Ok(u),
            Ok(_) => {}
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        prov_err("the new device did not appear in the Merkle tree in time; try again later")
    }))
}

/// Poll our Merkle-anchored sigchain until it contains the link `link_id` at `seqno`
/// (`MerkleCheckPostedUserSig`). Returns the verified user.
pub async fn wait_for_link(
    api: &Api,
    merkle: &Merkle,
    uid: &str,
    pinned_eldest: Option<&Kid>,
    seqno: u64,
    link_id: &[u8; 32],
    attempts: usize,
) -> Result<User> {
    let mut last_err = None;
    for i in 0..attempts {
        if i > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        merkle.expire();
        match user::load_user(api, merkle, UserRef::Uid(uid), pinned_eldest).await {
            Ok(u) if u.link_ids.get(seqno as usize - 1) == Some(link_id) => return Ok(u),
            Ok(u) if u.tail.is_some_and(|t| t.0 >= seqno) => {
                return Err(prov_err(
                    "another link took our new link's place in the sigchain",
                ));
            }
            Ok(_) => {}
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        prov_err("the new link did not appear in the Merkle tree in time; try again later")
    }))
}

/// `dev_id` is a live device of `u` whose signing key is a live sibkey and encryption key a live
/// subkey, both bound to that device.
pub fn device_is_active(u: &User, dev_id: &str, keys: &DeviceKeys) -> bool {
    let (s, e) = (keys.sig.kid(), keys.dh.kid());
    u.is_active_sibkey(&s)
        && u.is_active_subkey(&e)
        && u.kid_to_device.get(&s).map(String::as_str) == Some(dev_id)
        && u.kid_to_device.get(&e).map(String::as_str) == Some(dev_id)
        && u.keys.get(&e).and_then(|k| k.parent.as_ref()) == Some(&s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;
    use std::collections::HashSet;

    #[test]
    fn rejections() {
        let e = |code, http| Error::Api {
            endpoint: "key/multi".into(),
            status: crate::error::ApiStatus {
                code,
                http,
                ..Default::default()
            },
        };
        assert!(is_rejection(&e(1408, 200)));
        assert!(!is_rejection(&e(218, 500)));
        assert!(!is_rejection(&e(-502, 502)));
        assert!(!is_rejection(&crate::error::decode_err("bad JSON")));
    }

    #[test]
    fn device_names() {
        for ok in [
            "Linux Device",
            "rustkeybase-test",
            "a'b c",
            "x+yz",
            "Bob’s laptop",
            "abc",
        ] {
            assert!(check_device_name(ok).is_ok(), "{ok}");
        }
        assert_eq!(check_device_name("Bob’s—box").unwrap(), "Bob's-box");
        for bad in [
            "ab",
            "-abc",
            "abc-",
            "abc ",
            "a  bc",
            "a--bc",
            "a- -bc",
            "a_ 'bc",
            "é laptop",
            "laptop!",
            "",
            &"x".repeat(65),
        ] {
            assert!(check_device_name(bad).is_err(), "{bad:?}");
        }
        assert_eq!(normalize_device_name("My Lap-top"), "mylaptop");
        let mut u = User::default();
        u.devices.insert(
            "d".into(),
            crate::user::Device {
                id: "d".into(),
                name: "My Laptop".into(),
                ..Default::default()
            },
        );
        assert_eq!(name_in_use(&u, "my-laptop"), Some("My Laptop"));
        assert_eq!(name_in_use(&u, "my laptop 2"), None);
        let id = new_device_id();
        assert!(id.len() == 32 && id.ends_with("18"));
    }

    #[test]
    fn transformed_device_names_obey_the_same_punctuation_rules() {
        for bad in [
            "Laptop—", "Laptop–", "Laptop‘", "Laptop’", "Laptop——name",
            "Laptop— —name", "Laptop_—name", "Laptop’ ’name",
        ] {
            assert!(check_device_name(bad).is_err(), "{bad:?}");
        }
        for (typed, expected) in [
            ("Bob’s—box", "Bob's-box"),
            ("Alice‘s laptop", "Alice's laptop"),
            ("My—new–computer", "My-new-computer"),
        ] {
            let name = check_device_name(typed).unwrap();
            assert_eq!(name, expected);
            assert_eq!(check_device_name(&name).unwrap(), name);
        }
    }

    fn raw(payload: &str, sig: &NaclSigInfo) -> Json {
        json!({
            "seqno": serde_json::from_str::<Json>(payload).unwrap()["seqno"],
            "sig_version": 1,
            "payload_json": payload,
            "si1": crate::crypto::b64_encode(&sig.sig),
        })
    }

    /// Links we build replay through our own verifier: an eldest device, a paper key, then the
    /// new device delegated by the paper key.
    #[test]
    fn delegation_links_verify() {
        let uid = user::uid_from_username("alice");
        let eldest = SigningKey::from_seed(&[1; 32]);
        let paper = DeviceKeys {
            sig: SigningKey::from_seed(&[2; 32]),
            dh: crate::crypto::DhKey::from_secret(&[3; 32]),
        };
        let root = Root {
            seqno: 9_000_000,
            hash_meta: [4; 32],
            ctime: 1_800_000_000,
            root_hash: [5; 64],
            legacy_uid_root: None,
            skips: Default::default(),
            pvl_hash: None,
            proof_services_hash: None,
        };
        let mut u = User {
            uid: uid.clone(),
            username: "alice".into(),
            ..Default::default()
        };
        // Chain: 1 eldest (self-signed), 2 sibkey paper (signed by eldest).
        let e1 = json!({"body":{"key":{"host":"keybase.io","kid":eldest.kid().to_hex(),"uid":uid,"username":"alice"},"type":"eldest","version":1},"ctime":1,"expire_in":1,"prev":null,"seqno":1,"tag":"signature"});
        let p1 = go_json(&e1).unwrap();
        let s1 = eldest.sign_info_v0(p1.as_bytes());
        u.eldest = Some(eldest.kid());
        u.tail = Some((1, crate::crypto::sha256(p1.as_bytes())));
        let pdev = NewDevice {
            id: new_device_id(),
            name: "paper".into(),
            keys: paper.clone(),
        };
        let eldest_keys = DeviceKeys {
            sig: eldest.clone(),
            dh: crate::crypto::DhKey::from_secret(&[6; 32]),
        };
        let [p2, _] = delegation_links(&u, &eldest_keys, &pdev, &root, 2).unwrap();
        u.tail = Some((2, p2.link_id));
        let dev = NewDevice::generate("new one");
        let [l3, l4] = delegation_links(&u, &paper, &dev, &root, 3).unwrap();
        assert_eq!((l3.seqno, l4.seqno), (3, 4));
        let links = vec![
            raw(&p1, &s1),
            raw(&p2.payload, &p2.sig),
            raw(&l3.payload, &l3.sig),
            raw(&l4.payload, &l4.sig),
        ];
        let bundles: HashSet<Kid> = [
            eldest.kid(),
            paper.sig.kid(),
            dev.keys.sig.kid(),
            dev.keys.dh.kid(),
        ]
        .into();
        let v = user::verify_chain(&uid, "alice", &links, &bundles, None).unwrap();
        assert!(device_is_active(&v, &dev.id, &dev.keys));
        assert_eq!(v.devices[&dev.id].name, "new one");
        assert_eq!(v.devices[&dev.id].typ, "desktop");
        // The key/multi item: sig id and short id derived from the posted packet.
        let a = l3.arg();
        let pkt = crate::crypto::b64_decode(a["sig"].as_str().unwrap()).unwrap();
        assert_eq!(a["sig_id_base"], hex::encode(crate::crypto::sha256(&pkt)));
        assert_eq!(a["signing_kid"], paper.sig.kid().to_hex());
        assert_eq!(a["sig_id_short"].as_str().unwrap().len(), 36);
        // Sorted keys, no whitespace, as Go's jsonw writes them.
        assert!(l3.payload.starts_with("{\"body\":{\"device\":{\"id\":"));
        assert!(l3.payload.contains("\"sibkey\":{\"kid\":"));
    }
}
