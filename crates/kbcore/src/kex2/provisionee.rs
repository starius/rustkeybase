//! The new device's side of kex2 (`engine/kex2_provisionee.go`; docs/protocol/kex2.md §5):
//! answer the provisioner's `hello2` with our device and reverse signature, check its counter
//! signature, and build the `key/multi` request that adds us, as paper-key provisioning
//! (`provision.rs`) does. Stricter than Go: the provisioner must be an active device of the user
//! in our Merkle-anchored sigchain, and its link must extend that chain's tail.

use crate::api::Api;
use crate::crypto::{DhKey, Kid, NaclEncryptionInfo, NaclSigInfo, PukKeys, secret32};
use crate::error::{Error, Result};
use crate::merkle::{FRESHNESS, Merkle, Root};
use crate::msgpack::{self, Value};
use crate::provision::{self, LinkArgs, NewDevice, SignedLink, go_json, unix_now};
use crate::user::{self, User, UserRef};
use serde_json::{Value as Json, json};
use std::sync::Arc;
use zeroize::Zeroizing;

fn err(m: impl std::fmt::Display) -> Error {
    Error::Login(m.to_string())
}

/// The provisionee's state between `hello2` and `didCounterSign2`.
pub struct Provisionee {
    uid: String,
    pinned_eldest: Option<Kid>,
    device: NewDevice,
    api: Api,
    merkle: Arc<Merkle>,
    hello: Option<Hello>,
}

struct Hello {
    /// The provisioner's signing key.
    provisioner: Kid,
    /// Our sibkey link with the reverse signature: what the provisioner must sign.
    link: Json,
    token: Zeroizing<String>,
    csrf: Zeroizing<String>,
}

/// A verified delegation of our device, ready for `key/multi`.
pub struct Accepted {
    pub links: [SignedLink; 2],
    pub body: Json,
    /// Authenticated with the provisioner's session (`hello2`'s token).
    pub api: Api,
    /// Our Merkle-anchored self, as checked just before.
    pub user: User,
    /// The provisioner's device name.
    pub provisioner: String,
    /// The account's LKS client half and its generation, from `ppsEncrypted` (`None` if the
    /// other device sent none we could open).
    pub lks: Option<Lks>,
}

/// The local key security part of a passphrase stream (`stream[96..128]`) and its generation.
pub struct Lks {
    pub client_half: Zeroizing<[u8; 32]>,
    pub generation: i64,
}

/// Bytes of a passphrase stream (pwh, eddsa, dh, lks: 32 each) and where the LKS part starts.
const PPS_LEN: usize = 128;
const LKS_INDEX: usize = 96;

/// Open `ppsEncrypted` (a `PassphraseStream` sealed to our new encryption key from an
/// ephemeral key, `EncryptToString(packed, nil)`) and keep only its LKS part. Never logged.
pub fn open_pps(armored: &str, ours: &DhKey) -> Result<Lks> {
    let opened = NaclEncryptionInfo::from_armored(armored.trim())?
        .open(ours)
        .map_err(|_| err("kex2: cannot open the passphrase stream"))?;
    let mut v = msgpack::decode(&opened)?;
    let lks = lks_of(&v);
    // The decoded copy of the stream is wiped too.
    if let Value::Map(m) = &mut v {
        for (_, x) in m.iter_mut() {
            if let Value::Binary(b) = x {
                zeroize::Zeroize::zeroize(b);
            }
        }
    }
    lks
}

fn lks_of(v: &Value) -> Result<Lks> {
    let stream = Zeroizing::new(msgpack::as_bytes(msgpack::req(v, "passphraseStream")?)?);
    if stream.len() != PPS_LEN {
        return Err(err("kex2: bad passphrase stream length"));
    }
    let generation = msgpack::as_i64(msgpack::req(v, "generation")?)?;
    if generation < 1 {
        return Err(err("kex2: bad passphrase generation"));
    }
    let client_half =
        secret32(&stream[LKS_INDEX..]).ok_or_else(|| err("kex2: bad passphrase stream"))?;
    if client_half.iter().all(|b| *b == 0) {
        return Err(err("kex2: empty LKS client half"));
    }
    Ok(Lks {
        client_half,
        generation,
    })
}

fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    msgpack::req(v, k)?
        .as_str()
        .ok_or_else(|| err(format!("kex2: {k} is not a string")))
}

/// The device of the active sibkey that signs `link`, if `link` is a sibkey link that extends
/// exactly `user`'s chain tail, for this user, with an active desktop or mobile device as signer.
/// Returns the signer's KID and device name.
pub fn check_link(user: &User, link: &Json) -> Result<(Kid, String)> {
    let bad = |m: &str| err(format!("the other device sent a bad link: {m}"));
    let eldest = user
        .eldest
        .as_ref()
        .ok_or_else(|| err("the account has no current sigchain (reset?)"))?;
    let (seqno, tail) = user
        .tail
        .ok_or_else(|| err("the account has an empty sigchain"))?;
    let body = &link["body"];
    let key = &body["key"];
    if link["tag"] != "signature" || body["type"] != "sibkey" || body["version"] != 1 {
        return Err(bad("not a sibkey link"));
    }
    // The skeleton has no sibkey section (`KeyProof` without a new key); ours has one.
    if !(body["sibkey"].is_object() || body["sibkey"].is_null()) {
        return Err(bad("bad sibkey section"));
    }
    if key["uid"] != user.uid.as_str() || key["username"] != user.username.as_str() {
        return Err(err(
            "the other device is logged in as a different user than the one you entered",
        ));
    }
    if key["host"] != "keybase.io" || key["eldest_kid"] != eldest.to_hex().as_str() {
        return Err(bad("wrong eldest key"));
    }
    if link["seqno"].as_u64() != Some(seqno + 1) || link["prev"] != hex::encode(tail).as_str() {
        return Err(bad(
            "it does not extend our sigchain (has the account changed meanwhile?)",
        ));
    }
    let kid = key["kid"]
        .as_str()
        .and_then(|k| Kid::from_hex(k).ok())
        .ok_or_else(|| bad("no signing key"))?;
    let device = user
        .device_of(&kid)
        .filter(|d| matches!(d.typ.as_str(), "desktop" | "mobile"))
        .filter(|_| user.is_active_sibkey(&kid));
    match device {
        Some(d) => Ok((kid, d.name.clone())),
        None => Err(err(
            "the other device is not an active device of this account",
        )),
    }
}

impl Provisionee {
    /// `device` is the new device (name checked, keys generated); `api` is unauthenticated.
    pub fn new(
        uid: &str,
        pinned_eldest: Option<Kid>,
        device: NewDevice,
        api: Api,
        merkle: Arc<Merkle>,
    ) -> Provisionee {
        Provisionee {
            uid: uid.into(),
            pinned_eldest,
            device,
            api,
            merkle,
            hello: None,
        }
    }

    async fn me(&self) -> Result<User> {
        user::load_user(
            &self.api,
            &self.merkle,
            UserRef::Uid(&self.uid),
            self.pinned_eldest.as_ref(),
        )
        .await
    }

    /// `HandleHello2`: check the provisioner's skeleton link against our fresh Merkle-anchored
    /// sigchain, fill in our device and sign it in reverse. Returns the `Hello2Res`.
    pub async fn hello2(&mut self, arg: &Value) -> Result<Value> {
        if str_field(arg, "uid")? != self.uid {
            return Err(err("Provisioner is a different user than we wanted."));
        }
        let user = self.me().await?;
        self.answer_hello(&user, arg)
    }

    /// [`Provisionee::hello2`] against `user` (our verified self).
    pub fn answer_hello(&mut self, user: &User, arg: &Value) -> Result<Value> {
        if self.hello.is_some() {
            return Err(err("kex2: hello2 called twice"));
        }
        if str_field(arg, "uid")? != self.uid || user.uid != self.uid {
            return Err(err("Provisioner is a different user than we wanted."));
        }
        let mut link: Json = serde_json::from_str(str_field(arg, "sigBody")?)
            .map_err(|e| err(format!("kex2: bad sigBody: {e}")))?;
        let (provisioner, _) = check_link(user, &link)?;
        let (sig_kid, keys) = (self.device.keys.sig.kid(), &self.device.keys);
        // `addDeviceSibkey` (Device.Export for a sibkey), then `reverseSig`.
        link["body"]["device"] = json!({
            "id": self.device.id,
            "kid": sig_kid.to_hex(),
            "name": self.device.name,
            "status": 1,
            "type": "desktop",
        });
        link["body"]["sibkey"]["kid"] = json!(sig_kid.to_hex());
        link["body"]["sibkey"]["reverse_sig"] = Json::Null;
        let reverse = keys.sig.sign_info_v0(go_json(&link)?.as_bytes());
        link["body"]["sibkey"]["reverse_sig"] = json!(reverse.to_armored());
        let payload = go_json(&link)?;
        self.hello = Some(Hello {
            provisioner,
            link,
            token: Zeroizing::new(str_field(arg, "token")?.to_string()),
            csrf: Zeroizing::new(str_field(arg, "csrf")?.to_string()),
        });
        // No device EK (as after paper-key provisioning): the provisioner then boxes no user EK.
        Ok(msgpack::map([
            ("deviceEkKID", Value::from("")),
            ("encryptionKey", Value::from(keys.dh.kid().to_hex())),
            ("sigPayload", Value::from(payload)),
        ]))
    }

    /// `HandleDidCounterSign2`: the provisioner's signature must be over exactly the link we
    /// reverse-signed, by the same active device; the PUK box must hold the sigchain's latest
    /// per-user key. Builds our subkey link and the `key/multi` body (nothing is sent). The
    /// passphrase stream (`ppsEncrypted`) is not opened.
    pub async fn did_counter_sign2(&mut self, arg: &Value) -> Result<Accepted> {
        // Still an active device of ours, and still the next link of our chain.
        let user = self.me().await?;
        let root = self.merkle.root(&self.api, FRESHNESS).await?;
        self.accept(user, &root, arg)
    }

    /// [`Provisionee::did_counter_sign2`] against `user` (our freshly verified self) and `root`.
    pub fn accept(&mut self, user: User, root: &Root, arg: &Value) -> Result<Accepted> {
        let hello = self
            .hello
            .take()
            .ok_or_else(|| err("kex2: didCounterSign2 before hello2"))?;
        let sig = match msgpack::req(arg, "sig")? {
            Value::String(s) => s.as_str().map(str::to_string),
            v => msgpack::as_bytes(v).ok().and_then(|b| String::from_utf8(b).ok()),
        }
        .ok_or_else(|| err("kex2: bad sig"))?;
        let sig = NaclSigInfo::from_armored(sig.trim())?;
        if sig.kid != hello.provisioner {
            return Err(err("the other device signed with another key"));
        }
        let payload = sig.verify()?.to_vec();
        let signed: Json = serde_json::from_slice(&payload)
            .map_err(|e| err(format!("kex2: bad signed link: {e}")))?;
        if signed != hello.link {
            return Err(err("the other device signed something other than our device"));
        }
        let (kid, provisioner) = check_link(&user, &signed)?;
        if kid != hello.provisioner {
            return Err(err("the other device signed with another key"));
        }
        let eldest = user.eldest.clone().expect("checked by check_link");
        let seqno = signed["seqno"].as_u64().expect("checked by check_link");
        let (sig_kid, enc_kid) = (self.device.keys.sig.kid(), self.device.keys.dh.kid());
        let sib = SignedLink::from_signature(
            String::from_utf8(payload).map_err(|_| err("kex2: signed link is not UTF-8"))?,
            sig,
            seqno,
            "sibkey",
            sig_kid.clone(),
            &eldest,
        );
        let puk = puk_section(&user, msgpack::get(arg, "pukBox"), &self.device.keys.dh, &kid)?;
        // `dhKeyProof`: the subkey link, signed by our new signing key.
        let a = LinkArgs {
            user: &user,
            eldest: &eldest,
            root,
            ctime: unix_now(),
        };
        let sub = a.link(
            "subkey",
            &sig_kid,
            seqno + 1,
            &sib.link_id,
            json!({"kid": enc_kid.to_hex(), "parent_kid": sig_kid.to_hex()}),
            json!({"id": self.device.id, "kid": enc_kid.to_hex(), "status": 1}),
        );
        let sub = SignedLink::new(
            go_json(&sub)?,
            &self.device.keys.sig,
            seqno + 1,
            "subkey",
            enc_kid,
            &eldest,
        );
        let links = [sib, sub];
        let body = provision::key_multi_body(&links, puk);
        let api = self.api.with_token(hello.token, hello.csrf);
        // Not needed to log in; kept for approving devices later (kex2.md §6).
        let lks = match msgpack::get(arg, "ppsEncrypted").and_then(Value::as_str) {
            Some(a) if !a.is_empty() => match open_pps(a, &self.device.keys.dh) {
                Ok(l) => Some(l),
                Err(e) => {
                    crate::log::failed(module_path!(), "opening the kex2 passphrase stream", &e);
                    None
                }
            },
            _ => None,
        };
        Ok(Accepted {
            links,
            body,
            api,
            user,
            provisioner,
            lks,
        })
    }
}

/// The `per_user_key` section for `key/multi` from the provisioner's box (`pukBox`): for our
/// encryption key, sealed by the provisioner's own encryption key, holding the seed of the
/// sigchain's latest generation. `None` if the user has no per-user keys.
pub fn puk_section(
    user: &User,
    pukbox: Option<&Value>,
    ours: &DhKey,
    provisioner: &Kid,
) -> Result<Option<Json>> {
    let Some(latest) = user.latest_puk() else {
        return Ok(None);
    };
    let b = pukbox
        .filter(|b| !b.is_nil())
        .ok_or_else(|| err("the other device sent no per-user key"))?;
    let generation = msgpack::req(b, "generation")?
        .as_u64()
        .ok_or_else(|| err("kex2: bad PUK generation"))?;
    let armored = str_field(b, "box")?;
    let receiver = str_field(b, "receiverKID")?;
    if generation != u64::from(latest.generation) {
        return Err(err(format!(
            "the other device sent per-user key generation {generation}, the sigchain has {}",
            latest.generation
        )));
    }
    if receiver != ours.kid().to_hex() {
        return Err(err("the per-user key box is for another key"));
    }
    let nei = NaclEncryptionInfo::from_armored(armored)?;
    let from = user.kid_to_device.get(&nei.sender);
    if !user.is_active_subkey(&nei.sender) || from != user.kid_to_device.get(provisioner) {
        return Err(err(
            "the per-user key box is not from the other device's encryption key",
        ));
    }
    let seed = secret32(&nei.open(ours)?).ok_or_else(|| err("PUK seed is not 32 bytes"))?;
    let keys = PukKeys::from_seed(&seed);
    if keys.sig.kid() != latest.sig_kid || keys.dh.kid() != latest.enc_kid {
        return Err(err(
            "the per-user key from the other device does not match the sigchain",
        ));
    }
    Ok(Some(json!({
        "boxes": [{"box": armored, "generation": generation, "receiver_kid": receiver}],
        "generation": generation,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{DeviceKeys, SigningKey};
    use crate::provision::delegation_links;
    use crate::user::PukPublic;
    use std::collections::HashSet;

    fn root() -> Root {
        Root {
            seqno: 9_000_000,
            hash_meta: [4; 32],
            ctime: 1_800_000_000,
            root_hash: [5; 64],
            legacy_uid_root: None,
            skips: Default::default(),
            pvl_hash: None,
            proof_services_hash: None,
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

    /// A chain: 1 eldest key, 2-3 the desktop device X (the provisioner), 4-5 a paper key.
    struct Chain {
        uid: String,
        links: Vec<Json>,
        bundles: HashSet<Kid>,
        x: DeviceKeys,
        paper: DeviceKeys,
        user: User,
    }

    fn chain() -> Chain {
        let uid = user::uid_from_username("alice");
        let eldest = SigningKey::from_seed(&[1; 32]);
        let mut u = User {
            uid: uid.clone(),
            username: "alice".into(),
            ..Default::default()
        };
        let e1 = json!({"body":{"key":{"host":"keybase.io","kid":eldest.kid().to_hex(),"uid":uid,"username":"alice"},"type":"eldest","version":1},"ctime":1,"expire_in":1,"prev":null,"seqno":1,"tag":"signature"});
        let p1 = go_json(&e1).unwrap();
        let s1 = eldest.sign_info_v0(p1.as_bytes());
        u.eldest = Some(eldest.kid());
        u.tail = Some((1, crate::crypto::sha256(p1.as_bytes())));
        let ek = DeviceKeys {
            sig: eldest.clone(),
            dh: DhKey::from_secret(&[6; 32]),
        };
        let x = NewDevice::generate("laptop");
        let [l2, l3] = delegation_links(&u, &ek, &x, &root(), 2).unwrap();
        u.tail = Some((3, l3.link_id));
        let mut paper = NewDevice::generate("paper");
        paper.keys = DeviceKeys::generate();
        let [l4, l5] = delegation_links(&u, &x.keys, &paper, &root(), 3).unwrap();
        let mut links = vec![raw(&p1, &s1)];
        for l in [&l2, &l3, &l4, &l5] {
            links.push(raw(&l.payload, &l.sig));
        }
        let bundles: HashSet<Kid> = [
            eldest.kid(),
            x.keys.sig.kid(),
            x.keys.dh.kid(),
            paper.keys.sig.kid(),
            paper.keys.dh.kid(),
        ]
        .into();
        let mut user = user::verify_chain(&uid, "alice", &links, &bundles, None).unwrap();
        // Make the paper key a paper key (delegation_links writes "desktop").
        let pid = user.kid_to_device[&paper.keys.sig.kid()].clone();
        user.devices.get_mut(&pid).unwrap().typ = "backup".into();
        Chain {
            uid,
            links,
            bundles,
            x: x.keys,
            paper: paper.keys,
            user,
        }
    }

    /// What the provisioner sends in `hello2`: its skeleton sibkey link (`KeyProof`).
    fn hello(c: &Chain, signer: &DeviceKeys, prev_seqno: u64) -> (Value, Json) {
        let u = &c.user;
        let a = LinkArgs {
            user: u,
            eldest: u.eldest.as_ref().unwrap(),
            root: &root(),
            ctime: 10,
        };
        let skel = a.link(
            "sibkey",
            &signer.sig.kid(),
            prev_seqno + 1,
            &u.link_ids[prev_seqno as usize - 1],
            Json::Null,
            Json::Null,
        );
        let mut skel = skel;
        skel["body"].as_object_mut().unwrap().remove("sibkey");
        let arg = msgpack::map([
            ("csrf", Value::from("csrf")),
            ("sigBody", Value::from(go_json(&skel).unwrap())),
            ("token", Value::from("token")),
            ("uid", Value::from(c.uid.as_str())),
        ]);
        (arg, skel)
    }

    fn provisionee(c: &Chain) -> Provisionee {
        Provisionee::new(
            &c.uid,
            None,
            NewDevice::generate("new computer"),
            Api::new().unwrap(),
            Arc::new(Merkle::new(None)),
        )
    }

    /// The provisioner's `CounterSign2`: rebuild the link from its skeleton plus our device and
    /// key, check the reverse signature, sign.
    fn counter_sign(x: &DeviceKeys, skel: &Json, res: &Value) -> Value {
        counter_sign_tweaked(x, skel, res, |_| {})
    }

    fn counter_sign_tweaked(x: &DeviceKeys, skel: &Json, res: &Value, tweak: impl Fn(&mut Json)) -> Value {
        let ours: Json = serde_json::from_str(str_field(res, "sigPayload").unwrap()).unwrap();
        let mut proof = skel.clone();
        proof["body"]["device"] = ours["body"]["device"].clone();
        proof["body"]["sibkey"]["kid"] = ours["body"]["sibkey"]["kid"].clone();
        proof["body"]["sibkey"]["reverse_sig"] = Json::Null;
        let rev = NaclSigInfo::from_armored(ours["body"]["sibkey"]["reverse_sig"].as_str().unwrap()).unwrap();
        assert_eq!(rev.payload, go_json(&proof).unwrap().as_bytes());
        rev.verify().unwrap();
        proof["body"]["sibkey"]["reverse_sig"] = ours["body"]["sibkey"]["reverse_sig"].clone();
        tweak(&mut proof);
        let sig = x.sig.sign_info_v0(go_json(&proof).unwrap().as_bytes());
        msgpack::map([
            ("ppsEncrypted", Value::from("")),
            ("sig", msgpack::bin(sig.to_armored().into_bytes())),
        ])
    }

    #[test]
    fn provisioned_by_an_active_device() {
        let c = chain();
        let mut p = provisionee(&c);
        let (arg, skel) = hello(&c, &c.x, 5);
        let res = p.answer_hello(&c.user, &arg).unwrap();
        assert_eq!(str_field(&res, "encryptionKey").unwrap(), p.device.keys.dh.kid().to_hex());
        assert_eq!(str_field(&res, "deviceEkKID").unwrap(), "");
        let cs = counter_sign(&c.x, &skel, &res);
        let acc = p.accept(c.user.clone(), &root(), &cs).unwrap();
        assert_eq!(acc.provisioner, "laptop");
        let [sib, sub] = &acc.links;
        assert_eq!((sib.seqno, sub.seqno), (6, 7));
        let sigs = acc.body["sigs"].as_array().unwrap();
        assert_eq!(sigs[0]["signing_kid"], c.x.sig.kid().to_hex());
        assert_eq!(sigs[0]["type"], "sibkey");
        assert_eq!(sigs[1]["signing_kid"], p.device.keys.sig.kid().to_hex());
        assert!(acc.body.get("per_user_key").is_none());
        // The posted links replay through our own verifier.
        let mut links = c.links.clone();
        links.push(raw(&sib.payload, &NaclSigInfo::from_armored(sigs[0]["sig"].as_str().unwrap()).unwrap()));
        links.push(raw(&sub.payload, &NaclSigInfo::from_armored(sigs[1]["sig"].as_str().unwrap()).unwrap()));
        let mut bundles = c.bundles.clone();
        bundles.extend([p.device.keys.sig.kid(), p.device.keys.dh.kid()]);
        let v = user::verify_chain(&c.uid, "alice", &links, &bundles, None).unwrap();
        assert!(provision::device_is_active(&v, &p.device.id, &p.device.keys));
        assert_eq!(v.devices[&p.device.id].name, "new computer");
    }

    #[test]
    fn refused() {
        let c = chain();
        // Someone else's uid.
        let (mut arg, _) = hello(&c, &c.x, 5);
        if let Value::Map(m) = &mut arg {
            m.retain(|(k, _)| k.as_str() != Some("uid"));
            m.push((Value::from("uid"), Value::from(user::uid_from_username("bob"))));
        }
        assert!(provisionee(&c).answer_hello(&c.user, &arg).is_err());
        // A paper key is not a device that can provision.
        let (arg, _) = hello(&c, &c.paper, 5);
        let e = provisionee(&c).answer_hello(&c.user, &arg).unwrap_err();
        assert!(e.to_string().contains("not an active device"), "{e}");
        // A link that does not extend our tail.
        let (arg, _) = hello(&c, &c.x, 4);
        assert!(provisionee(&c).answer_hello(&c.user, &arg).is_err());
        // A counter signature over something else, or by another key.
        let (arg, skel) = hello(&c, &c.x, 5);
        let mut p = provisionee(&c);
        let res = p.answer_hello(&c.user, &arg).unwrap();
        let cs = counter_sign_tweaked(&c.x, &skel, &res, |p| p["ctime"] = json!(11));
        assert!(p.accept(c.user.clone(), &root(), &cs).is_err());
        let mut p = provisionee(&c);
        let res = p.answer_hello(&c.user, &arg).unwrap();
        let cs = counter_sign(&c.paper, &skel, &res);
        assert!(p.accept(c.user.clone(), &root(), &cs).is_err());
        // The chain moved on between hello and the counter signature.
        let mut p = provisionee(&c);
        let res = p.answer_hello(&c.user, &arg).unwrap();
        let cs = counter_sign(&c.x, &skel, &res);
        let mut moved = c.user.clone();
        moved.tail = Some((6, [9; 32]));
        assert!(p.accept(moved, &root(), &cs).is_err());
    }

    #[test]
    fn passphrase_stream_keeps_only_the_lks_half() {
        let ours = DhKey::generate();
        let seal = |stream: Vec<u8>, generation: i64| {
            let packed = msgpack::encode(&msgpack::map([
                ("passphraseStream", Value::Binary(stream)),
                ("generation", Value::from(generation)),
            ]));
            NaclEncryptionInfo::seal(&packed, &DhKey::generate(), &ours.kid())
                .unwrap()
                .to_armored()
        };
        // An LKS-only stream, as Go sends from the secret store.
        let mut stream = vec![0u8; PPS_LEN];
        stream[LKS_INDEX..].copy_from_slice(&[7; 32]);
        let l = open_pps(&seal(stream.clone(), 3), &ours).unwrap();
        assert_eq!((*l.client_half, l.generation), ([7; 32], 3));
        // Sealed to another key, short, zero or without a generation: refused.
        assert!(open_pps(&seal(stream.clone(), 3), &DhKey::generate()).is_err());
        assert!(open_pps(&seal(stream[..96].to_vec(), 3), &ours).is_err());
        assert!(open_pps(&seal(vec![0; PPS_LEN], 3), &ours).is_err());
        assert!(open_pps(&seal(stream, 0), &ours).is_err());
    }

    #[test]
    fn puk_box_checks() {
        let mut c = chain();
        let ours = DhKey::generate();
        let seed = [7u8; 32];
        let keys = PukKeys::from_seed(&seed);
        c.user.puks.insert(
            3,
            PukPublic {
                generation: 3,
                sig_kid: keys.sig.kid(),
                enc_kid: keys.dh.kid(),
                seqno: 5,
                signed_by: c.x.sig.kid(),
            },
        );
        let pukbox = |from: &DhKey, seed: &[u8; 32], g: u32| {
            let b = NaclEncryptionInfo::seal(seed, from, &ours.kid()).unwrap();
            msgpack::map([
                ("box", Value::from(b.to_armored())),
                ("generation", Value::from(g)),
                ("receiverKID", Value::from(ours.kid().to_hex())),
            ])
        };
        let xk = c.x.sig.kid();
        let s = puk_section(&c.user, Some(&pukbox(&c.x.dh, &seed, 3)), &ours, &xk).unwrap().unwrap();
        assert_eq!(s["generation"], 3);
        assert_eq!(s["boxes"][0]["receiver_kid"], ours.kid().to_hex());
        // Missing, stale, wrong seed, or sealed by another device's key.
        assert!(puk_section(&c.user, None, &ours, &xk).is_err());
        assert!(puk_section(&c.user, Some(&pukbox(&c.x.dh, &seed, 2)), &ours, &xk).is_err());
        assert!(puk_section(&c.user, Some(&pukbox(&c.x.dh, &[8; 32], 3)), &ours, &xk).is_err());
        assert!(puk_section(&c.user, Some(&pukbox(&c.paper.dh, &seed, 3)), &ours, &xk).is_err());
    }
}
