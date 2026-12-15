//! The existing device's side of kex2 (`engine/kex2_provisioner.go`; docs/protocol/kex2.md §6):
//! send the new device a skeleton sibkey link extending our chain, rebuild the link from that
//! skeleton plus only the new device's `body.device` and `body.sibkey.kid`, check its reverse
//! signature, and counter-sign it with our device key; box our latest per-user key seed and an
//! LKS-only passphrase stream for the new device's encryption key. The new device posts it all.

use crate::crypto::{DeviceKeys, DhKey, KID_TYPE_DH, KID_TYPE_ED25519, Kid, NaclEncryptionInfo, NaclSigInfo, sha256};
use crate::error::{Error, Result};
use crate::merkle::Root;
use crate::msgpack::{self, Value, bin};
use crate::provision::{LinkArgs, check_device_name, go_json, name_in_use, new_device_puk_box};
use crate::puk::PukRing;
use crate::user::User;
use serde_json::{Value as Json, json};
use zeroize::{Zeroize, Zeroizing};

use super::provisionee::Lks;

fn err(m: impl std::fmt::Display) -> Error {
    Error::Device(m.to_string())
}

/// Bytes of a passphrase stream and where its LKS part starts (`lksIndex`).
const PPS_LEN: usize = 128;
const LKS_INDEX: usize = 96;

/// Our skeleton sibkey link (`KeyProof` with `Delegator{ExistingKey: our signing key,
/// DelegationType: sibkey}` and no new key): the next link of `user`'s chain, signed by
/// `signer`, without `body.device` and without a `body.sibkey` section.
pub fn skeleton(user: &User, signer: &Kid, root: &Root, ctime: i64) -> Result<Json> {
    let eldest = user
        .eldest
        .as_ref()
        .ok_or_else(|| err("the account has no current sigchain (reset?)"))?;
    let (seqno, tail) = user
        .tail
        .ok_or_else(|| err("the account has an empty sigchain"))?;
    let a = LinkArgs {
        user,
        eldest,
        root,
        ctime,
    };
    let mut link = a.link("sibkey", signer, seqno + 1, &tail, Json::Null, Json::Null);
    if let Some(b) = link["body"].as_object_mut() {
        b.remove("sibkey");
    }
    Ok(link)
}

/// The `hello2` argument (`Hello2Arg`): our uid, a session for the new device to post with
/// (`new_session`), and the skeleton.
pub fn hello2_arg(uid: &str, token: &str, csrf: &str, skeleton: &Json) -> Result<Value> {
    Ok(msgpack::map([
        ("uid", Value::from(uid)),
        ("token", Value::from(token)),
        ("csrf", Value::from(csrf)),
        ("sigBody", Value::from(go_json(skeleton)?)),
    ]))
}

/// The new device, as its `hello2` answer describes it, checked.
pub struct Candidate {
    pub device_id: String,
    pub name: String,
    /// `desktop` or `mobile`.
    pub typ: String,
    pub sig_kid: Kid,
    pub enc_kid: Kid,
    /// The seqno of the sibkey link.
    pub seqno: u64,
    /// The link to counter-sign: our skeleton, the new device and its reverse signature.
    proof: Json,
}

fn str_of<'a>(j: &'a Json, what: &str) -> Result<&'a str> {
    j.as_str()
        .ok_or_else(|| err(format!("the new device sent no {what}")))
}

/// `CounterSign2`'s checks on the new device's `Hello2Res`: rebuild the link from **our**
/// skeleton plus only `body.device` (re-exported as `Device.Export` does) and `body.sibkey.kid`,
/// and verify the reverse signature over it (`checkReverseSig`). Stricter than Go: the device
/// must be a new computer or phone with a valid, unused name, and its keys new to the account.
pub fn check_hello(user: &User, skeleton: &Json, res: &Value) -> Result<Candidate> {
    let enc = msgpack::req(res, "encryptionKey")?
        .as_str()
        .and_then(|k| Kid::from_hex(k).ok())
        .filter(|k| k.nacl_public(KID_TYPE_DH).is_some())
        .ok_or_else(|| err("the new device sent a bad encryption key"))?;
    let payload = msgpack::req(res, "sigPayload")?
        .as_str()
        .ok_or_else(|| err("the new device sent no link"))?;
    let theirs: Json =
        serde_json::from_str(payload).map_err(|_| err("the new device sent a bad link"))?;
    let sibkey = &theirs["body"]["sibkey"];
    let sig_kid = Kid::from_hex(str_of(&sibkey["kid"], "signing key")?)
        .ok()
        .filter(|k| k.nacl_public(KID_TYPE_ED25519).is_some())
        .ok_or_else(|| err("the new device sent a bad signing key"))?;
    let reverse = str_of(&sibkey["reverse_sig"], "reverse signature")?;

    // `ParseDevice` + `Device.Export(sibkey)`: id, kid, name, status, type (and nothing else).
    let d = &theirs["body"]["device"];
    let id = str_of(&d["id"], "device id")?;
    let id_ok = hex::decode(id).is_ok_and(|b| b.len() == 16 && b[15] == 0x18) && id == id.to_lowercase();
    if !id_ok {
        return Err(err("the new device sent a bad device id"));
    }
    if str_of(&d["kid"], "device key")? != sig_kid.to_hex() {
        return Err(err("the new device's key does not match its link"));
    }
    let name = str_of(&d["name"], "device name")?;
    if check_device_name(name).ok().as_deref() != Some(name) {
        return Err(err(format!("the new device's name {name:?} is not a valid device name")));
    }
    if let Some(used) = name_in_use(user, name) {
        return Err(err(format!(
            "the new device's name {name:?} is already used by {used:?} on this account"
        )));
    }
    if d["status"].as_i64() != Some(1) {
        return Err(err("the new device is not marked active"));
    }
    let typ = str_of(&d["type"], "device type")?;
    if !matches!(typ, "desktop" | "mobile") {
        return Err(err(format!("the new device is a {typ:?}, not a computer or phone")));
    }
    if user.devices.contains_key(id)
        || user.keys.contains_key(&sig_kid)
        || user.keys.contains_key(&enc)
    {
        return Err(err("the new device is already on this account"));
    }

    let mut proof = skeleton.clone();
    proof["body"]["device"] = json!({
        "id": id,
        "kid": sig_kid.to_hex(),
        "name": name,
        "status": 1,
        "type": typ,
    });
    proof["body"]["sibkey"] = json!({"kid": sig_kid.to_hex(), "reverse_sig": null});
    let msg = go_json(&proof)?;
    let rs = NaclSigInfo::from_armored(reverse.trim())
        .map_err(|_| err("the new device sent a bad reverse signature"))?;
    let signed = rs
        .verify()
        .map_err(|_| err("the new device's reverse signature does not verify"))?;
    if rs.kid != sig_kid || signed != msg.as_bytes() {
        return Err(err("the new device's reverse signature is not over our link"));
    }
    proof["body"]["sibkey"]["reverse_sig"] = json!(reverse);
    Ok(Candidate {
        device_id: id.to_string(),
        name: name.to_string(),
        typ: typ.to_string(),
        sig_kid,
        enc_kid: enc,
        seqno: skeleton["seqno"]
            .as_u64()
            .ok_or_else(|| err("bad skeleton"))?,
        proof,
    })
}

/// Our counter signature and what goes with it (`DidCounterSign2Arg`), and the id of the
/// signed link.
pub struct CounterSigned {
    pub arg: Value,
    pub link_id: [u8; 32],
}

/// `CounterSign2`: sign the checked link with our device key; seal an LKS-only passphrase
/// stream (`NewPassphraseStreamLKSecOnly`: zeros but the LKS client half, with its generation)
/// to the new device's encryption key from a throwaway key (`EncryptToString(packed, nil)`);
/// box our latest per-user key seed for it with our encryption key (`PrepareBoxForNewDevice`).
/// No user EK box (rustkeybase keeps none to share).
pub fn counter_sign(
    c: &Candidate,
    ours: &DeviceKeys,
    user: &User,
    puks: &PukRing,
    lks: &Lks,
) -> Result<CounterSigned> {
    let payload = go_json(&c.proof)?;
    let sig = ours.sig.sign_info_v0(payload.as_bytes());

    let mut stream = Zeroizing::new(vec![0u8; PPS_LEN]);
    stream[LKS_INDEX..].copy_from_slice(lks.client_half.as_ref());
    let mut v = msgpack::map([
        ("passphraseStream", Value::Binary(stream.to_vec())),
        ("generation", Value::from(lks.generation)),
    ]);
    let packed = Zeroizing::new(msgpack::encode(&v));
    if let Value::Map(m) = &mut v {
        for (_, x) in m.iter_mut() {
            if let Value::Binary(b) = x {
                b.zeroize();
            }
        }
    }
    let pps = NaclEncryptionInfo::seal(&packed, &DhKey::generate(), &c.enc_kid)?.to_armored();

    let mut arg = vec![
        ("sig", bin(sig.to_armored().into_bytes())),
        ("ppsEncrypted", Value::from(pps)),
    ];
    if let Some((generation, b)) = new_device_puk_box(user, puks, &ours.dh, &c.enc_kid)? {
        arg.push((
            "pukBox",
            msgpack::map([
                ("generation", Value::from(generation)),
                ("box", Value::from(b)),
                ("receiverKID", Value::from(c.enc_kid.to_hex())),
            ]),
        ));
    }
    Ok(CounterSigned {
        arg: msgpack::map(arg),
        link_id: sha256(payload.as_bytes()),
    })
}

/// Whether the new device is on `user`'s (Merkle-anchored) chain as we signed it: our link at
/// its seqno, its signing key an active sibkey of that device, and its encryption key an active
/// subkey of it.
pub fn is_added(user: &User, c: &Candidate, link_id: &[u8; 32]) -> bool {
    let of = |k: &Kid| user.kid_to_device.get(k).map(String::as_str) == Some(c.device_id.as_str());
    user.link_ids.get(c.seqno as usize - 1) == Some(link_id)
        && user.is_active_sibkey(&c.sig_kid)
        && user.is_active_subkey(&c.enc_kid)
        && of(&c.sig_kid)
        && of(&c.enc_kid)
}

#[cfg(test)]
mod tests {
    use super::super::provisionee::{Provisionee, open_pps};
    use super::*;
    use crate::api::Api;
    use crate::crypto::{PukKeys, SigningKey};
    use crate::merkle::Merkle;
    use crate::provision::{NewDevice, delegation_links};
    use crate::user::{self, PukPublic};
    use std::collections::HashSet;
    use std::sync::Arc;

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

    /// A chain: 1 eldest key, 2-3 our desktop device X. With a per-user key (seed 7) in `ring`.
    struct Chain {
        uid: String,
        links: Vec<Json>,
        bundles: HashSet<Kid>,
        x: DeviceKeys,
        user: User,
        ring: PukRing,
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
        u.tail = Some((1, sha256(p1.as_bytes())));
        let ek = DeviceKeys {
            sig: eldest.clone(),
            dh: DhKey::from_secret(&[6; 32]),
        };
        let x = NewDevice::generate("laptop");
        let [l2, l3] = delegation_links(&u, &ek, &x, &root(), 2).unwrap();
        let links = vec![raw(&p1, &s1), raw(&l2.payload, &l2.sig), raw(&l3.payload, &l3.sig)];
        let bundles: HashSet<Kid> = [eldest.kid(), x.keys.sig.kid(), x.keys.dh.kid()].into();
        let mut user = user::verify_chain(&uid, "alice", &links, &bundles, None).unwrap();
        let keys = PukKeys::from_seed(&[7; 32]);
        user.puks.insert(
            1,
            PukPublic {
                generation: 1,
                sig_kid: keys.sig.kid(),
                enc_kid: keys.dh.kid(),
                seqno: 3,
                signed_by: x.keys.sig.kid(),
            },
        );
        let mut ring = PukRing::default();
        ring.keys.insert(1, keys);
        Chain {
            uid,
            links,
            bundles,
            x: x.keys,
            user,
            ring,
        }
    }

    fn lks() -> Lks {
        Lks {
            client_half: Zeroizing::new([9; 32]),
            generation: 4,
        }
    }

    /// The whole exchange against our own provisionee: what we send is accepted, what it
    /// posts replays through our verifier, and it gets the LKS half and the per-user key.
    #[test]
    fn our_provisionee_accepts_what_we_send() {
        let c = chain();
        let skel = skeleton(&c.user, &c.x.sig.kid(), &root(), 10).unwrap();
        assert!(skel["body"].get("sibkey").is_none() && skel["body"].get("device").is_none());
        assert_eq!(skel["seqno"], 4);
        let arg = hello2_arg(&c.uid, "token", "csrf", &skel).unwrap();
        let mut y = Provisionee::new(
            &c.uid,
            None,
            NewDevice::generate("new computer"),
            Api::new().unwrap(),
            Arc::new(Merkle::new(None)),
        );
        let res = y.answer_hello(&c.user, &arg).unwrap();
        let cand = check_hello(&c.user, &skel, &res).unwrap();
        assert_eq!((cand.name.as_str(), cand.typ.as_str(), cand.seqno), ("new computer", "desktop", 4));
        let cs = counter_sign(&cand, &c.x, &c.user, &c.ring, &lks()).unwrap();
        let acc = y.accept(c.user.clone(), &root(), &cs.arg).unwrap();
        let l = acc.lks.as_ref().unwrap();
        assert_eq!((*l.client_half, l.generation), ([9; 32], 4));
        assert_eq!(acc.links[0].link_id, cs.link_id);
        assert_eq!(acc.body["per_user_key"]["generation"], 1);
        // What it would post verifies as a chain with the new device active.
        let sigs = acc.body["sigs"].as_array().unwrap();
        let mut links = c.links.clone();
        for (l, s) in acc.links.iter().zip(sigs) {
            links.push(raw(&l.payload, &NaclSigInfo::from_armored(s["sig"].as_str().unwrap()).unwrap()));
        }
        let mut bundles = c.bundles.clone();
        bundles.extend([cand.sig_kid.clone(), cand.enc_kid.clone()]);
        let v = user::verify_chain(&c.uid, "alice", &links, &bundles, None).unwrap();
        assert!(is_added(&v, &cand, &cs.link_id));
        assert!(!is_added(&c.user, &cand, &cs.link_id));
    }

    /// A `Hello2Res` as Go's provisionee builds it from our skeleton, with `tweak` applied to
    /// its link before the reverse signature (or after, with `after`).
    fn answer(
        skel: &Json,
        y: &SigningKey,
        tweak: impl Fn(&mut Json),
        after: impl Fn(&mut Json),
    ) -> Value {
        let mut j = skel.clone();
        j["body"]["device"] = json!({"id": "00112233445566778899aabbccddee18", "kid": y.kid().to_hex(), "name": "phone 2", "status": 1, "type": "mobile"});
        j["body"]["sibkey"]["kid"] = json!(y.kid().to_hex());
        j["body"]["sibkey"]["reverse_sig"] = Json::Null;
        tweak(&mut j);
        let rs = y.sign_info_v0(go_json(&j).unwrap().as_bytes());
        j["body"]["sibkey"]["reverse_sig"] = json!(rs.to_armored());
        after(&mut j);
        msgpack::map([
            ("deviceEkKID", Value::from("")),
            ("encryptionKey", Value::from(DhKey::generate().kid().to_hex())),
            ("sigPayload", Value::from(go_json(&j).unwrap())),
        ])
    }

    #[test]
    fn hello_checks() {
        let c = chain();
        let skel = skeleton(&c.user, &c.x.sig.kid(), &root(), 10).unwrap();
        let y = SigningKey::generate();
        let ok = check_hello(&c.user, &skel, &answer(&skel, &y, |_| {}, |_| {})).unwrap();
        assert_eq!((ok.name.as_str(), ok.typ.as_str()), ("phone 2", "mobile"));
        // Unknown device fields are dropped (Go re-exports the device), so a reverse signature
        // over them does not verify.
        let extra = answer(&skel, &y, |j| j["body"]["device"]["x"] = json!(1), |_| {});
        assert!(check_hello(&c.user, &skel, &extra).is_err());
        // Anything else changed in the link is not what we sign: the reverse signature fails.
        let moved = answer(&skel, &y, |j| j["seqno"] = json!(9), |_| {});
        assert!(check_hello(&c.user, &skel, &moved).is_err());
        // ...but changes outside what we take after the signature are ignored (as Go).
        let ignored = answer(&skel, &y, |_| {}, |j| j["ctime"] = json!(1));
        assert!(check_hello(&c.user, &skel, &ignored).is_ok());
        // A reverse signature by another key.
        let other = SigningKey::generate();
        let forged = answer(&skel, &y, |_| {}, |j| {
            let mut k = j.clone();
            k["body"]["sibkey"]["reverse_sig"] = Json::Null;
            j["body"]["sibkey"]["reverse_sig"] = json!(other.sign_info_v0(go_json(&k).unwrap().as_bytes()).to_armored());
        });
        assert!(check_hello(&c.user, &skel, &forged).is_err());
        // A name already used, a paper key, a bad device id, a name that is not one.
        for bad in [
            ("name", json!("Laptop")),
            ("type", json!("backup")),
            ("id", json!("00112233445566778899aabbccddee17")),
            ("name", json!("x")),
            ("status", json!(2)),
            ("kid", json!(other.kid().to_hex())),
        ] {
            let r = answer(&skel, &y, |j| j["body"]["device"][bad.0] = bad.1.clone(), |_| {});
            assert!(check_hello(&c.user, &skel, &r).is_err(), "{bad:?}");
        }
        // Our own device's key again.
        let mine = answer(&skel, &c.x.sig, |_| {}, |_| {});
        assert!(check_hello(&c.user, &skel, &mine).is_err());
    }

    #[test]
    fn counter_signature_and_boxes() {
        let c = chain();
        let skel = skeleton(&c.user, &c.x.sig.kid(), &root(), 10).unwrap();
        let y = SigningKey::generate();
        let ydh = DhKey::generate();
        let mut res = answer(&skel, &y, |_| {}, |_| {});
        if let Value::Map(m) = &mut res {
            m.retain(|(k, _)| k.as_str() != Some("encryptionKey"));
            m.push((Value::from("encryptionKey"), Value::from(ydh.kid().to_hex())));
        }
        let cand = check_hello(&c.user, &skel, &res).unwrap();
        let cs = counter_sign(&cand, &c.x, &c.user, &c.ring, &lks()).unwrap();
        // The signature is ours, over the link with the reverse signature in it.
        let sig = msgpack::as_bytes(msgpack::req(&cs.arg, "sig").unwrap()).unwrap();
        let sig = NaclSigInfo::from_armored(std::str::from_utf8(&sig).unwrap()).unwrap();
        assert_eq!(sig.kid, c.x.sig.kid());
        let signed: Json = serde_json::from_slice(sig.verify().unwrap()).unwrap();
        assert_eq!(signed["body"]["device"]["name"], "phone 2");
        assert!(signed["body"]["sibkey"]["reverse_sig"].is_string());
        assert_eq!(cs.link_id, sha256(&sig.payload));
        // The passphrase stream opens for the new device: LKS half only.
        let pps = msgpack::req(&cs.arg, "ppsEncrypted").unwrap().as_str().unwrap();
        let l = open_pps(pps, &ydh).unwrap();
        assert_eq!((*l.client_half, l.generation), ([9; 32], 4));
        // The per-user key box: our encryption key to theirs, the latest seed.
        let b = msgpack::req(&cs.arg, "pukBox").unwrap();
        assert_eq!(msgpack::req(b, "receiverKID").unwrap().as_str(), Some(ydh.kid().to_hex().as_str()));
        let nei = NaclEncryptionInfo::from_armored(msgpack::req(b, "box").unwrap().as_str().unwrap()).unwrap();
        assert_eq!(nei.sender, c.x.dh.kid());
        assert_eq!(nei.open(&ydh).unwrap().as_slice(), [7u8; 32]);
        // Without per-user keys there is no box.
        let mut nopuk = c.user.clone();
        nopuk.puks.clear();
        let cs = counter_sign(&cand, &c.x, &nopuk, &PukRing::default(), &lks()).unwrap();
        assert!(msgpack::get(&cs.arg, "pukBox").is_none());
    }
}
