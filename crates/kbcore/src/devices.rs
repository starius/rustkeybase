//! Our devices: the list (from our verified sigchain, plus the server's last-used times) and
//! device revocation following Go's `engine/revoke.go` (identify.md §7): a downgrade lease, a new
//! per-user key boxed for the remaining devices (with the previous seed in its `prev` box), a
//! reverse-signed `per_user_key` link and the `revoke` link, posted together to `key/multi`,
//! then confirmed through our Merkle-anchored chain.
//!
//! Not done (unlike Go): publishing a new user EK with the new per-user key. rustkeybase does
//! not make ephemeral keys; other devices that do (official clients) make a new user EK for the
//! new PUK generation when they next need one.

use crate::api::{Api, Auth};
use crate::crypto::{DeviceKeys, Kid, NaclEncryptionInfo, PukKeys, b64_encode, random_bytes};
use crate::ephemeral::{Ek, EkHost};
use crate::error::{Error, Result};
use crate::merkle::{Merkle, Root};
use crate::msgpack;
use crate::provision::{LinkArgs, go_json, unix_now, wait_for_link};
use crate::puk::PukRing;
use crate::user::{KeyStatus, User};
use serde_json::{Value as Json, json};
use std::collections::HashMap;

fn dev_err(m: impl std::fmt::Display) -> Error {
    Error::Device(m.to_string())
}

/// One device of ours, as the devices screen shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub id: String,
    pub name: String,
    /// `desktop`, `mobile` or `backup` (paper key).
    pub typ: String,
    pub active: bool,
    /// When its signing key was delegated (unix seconds).
    pub added: i64,
    /// When it was revoked (unix seconds).
    pub revoked: Option<i64>,
    /// Server-reported last use (unix seconds; active devices only; informational).
    pub last_used: Option<i64>,
    pub current: bool,
}

/// Our devices from the verified chain, active first, then newest first.
pub fn list(me: &User, current: &str, last_used: &HashMap<String, i64>) -> Vec<DeviceEntry> {
    let mut out: Vec<DeviceEntry> = me
        .devices
        .values()
        .filter_map(|d| {
            let sib = me
                .kid_to_device
                .iter()
                .filter(|(_, id)| **id == d.id)
                .filter_map(|(k, _)| me.keys.get(k))
                .find(|k| k.sibkey)?;
            let active = sib.status == KeyStatus::Active;
            Some(DeviceEntry {
                id: d.id.clone(),
                name: d.name.clone(),
                typ: d.typ.clone(),
                active,
                added: sib.delegated_ctime,
                revoked: sib.revoked_at.map(|(_, t)| t),
                last_used: last_used.get(&d.id).copied().filter(|_| active),
                current: d.id == current,
            })
        })
        .collect();
    out.sort_by(|a, b| b.active.cmp(&a.active).then(b.added.cmp(&a.added)));
    out
}

/// `key/fetch_private`'s per-device `last_used_time` (as Go's device history uses).
pub async fn last_used_times(api: &Api) -> Result<HashMap<String, i64>> {
    let r = api
        .get_json("key/fetch_private", &[], Auth::Required, &[0])
        .await?;
    Ok(r["devices"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(id, d)| Some((id.clone(), d["last_used_time"].as_i64()?)))
        .collect())
}

/// The keys `revoke` would revoke for `device_id`: its active sibkey and subkeys.
fn device_kids(me: &User, device_id: &str) -> Vec<Kid> {
    let mut kids: Vec<(bool, Kid)> = me
        .kid_to_device
        .iter()
        .filter(|(_, d)| d.as_str() == device_id)
        .filter_map(|(k, _)| me.keys.get(k))
        .filter(|k| k.status == KeyStatus::Active)
        .map(|k| (!k.sibkey, k.kid.clone()))
        .collect();
    kids.sort();
    kids.into_iter().map(|(_, k)| k).collect()
}

/// Why a device may not be revoked (Go's `RevokeLastDeviceError` / `RevokeCurrentDeviceError`).
pub fn check_revocable(me: &User, current: &str, device_id: &str, force_self: bool) -> Result<()> {
    if !me.devices.contains_key(device_id) || device_kids(me, device_id).is_empty() {
        return Err(dev_err("no such active device"));
    }
    let active = me
        .devices
        .keys()
        .filter(|d| !device_kids(me, d).is_empty())
        .count();
    if active <= 1 {
        return Err(dev_err("refusing to revoke the last device of the account"));
    }
    if device_id == current && !force_self {
        return Err(dev_err(
            "this is the device you are using; revoking it logs it out for good",
        ));
    }
    Ok(())
}

/// The new per-user key generation: seed, prev box and boxes for the remaining devices.
struct NewPuk {
    generation: u32,
    keys: PukKeys,
    server_arg: Json,
}

fn new_puk(me: &User, puks: &PukRing, ours: &DeviceKeys, revoking: &[Kid]) -> Result<NewPuk> {
    let uv = format!("{}%{}", me.uid, me.subchain_start);
    let want = crate::user::box_recipient(me, &uv)?;
    let (generation, old) = puks
        .latest()
        .ok_or_else(|| dev_err("per-user keys are not loaded"))?;
    if generation != want.generation
        || old.sig.kid() != want.sig_kid
        || old.dh.kid() != want.enc_kid
    {
        return Err(dev_err(
            "our per-user key secrets are not the sigchain's latest generation",
        ));
    }
    let seed: [u8; 32] = random_bytes();
    let keys = PukKeys::from_seed(&seed);
    let new_gen = generation + 1;

    // prev: [1, nonce, secretbox(old seed, prev key of the new seed)], msgpack, base64.
    let nonce: [u8; 24] = random_bytes();
    let sealed = crate::crypto::secretbox_seal(&keys.prev_key, &nonce, old.seed.as_ref());
    let prev = msgpack::encode(&msgpack::Value::Array(vec![
        1.into(),
        msgpack::bin(nonce.to_vec()),
        msgpack::bin(sealed),
    ]));

    // Boxes for the encryption subkeys of every remaining active device.
    let mut boxes = Vec::new();
    for dev in me.devices.keys() {
        let kids = device_kids(me, dev);
        if kids.is_empty() || kids.iter().any(|k| revoking.contains(k)) {
            continue;
        }
        let Some(enc) = kids.iter().find(|k| me.is_active_subkey(k) && k.is_nacl()) else {
            return Err(dev_err(format!("device {dev} has no encryption key")));
        };
        let b = NaclEncryptionInfo::seal(seed.as_ref(), &ours.dh, enc)?;
        boxes.push(json!({
            "box": b.to_armored(),
            "generation": new_gen,
            "receiver_kid": enc.to_hex(),
        }));
    }
    if boxes.is_empty() {
        return Err(dev_err(
            "no device would be left to receive the new per-user key",
        ));
    }
    Ok(NewPuk {
        generation: new_gen,
        keys,
        server_arg: json!({
            "boxes": boxes,
            "generation": new_gen,
            "prev": b64_encode(&prev),
        }),
    })
}

/// The signed links: optional `per_user_key`, then `revoke`; plus the last link's (seqno, id).
#[allow(clippy::type_complexity)]
fn revoke_links(
    me: &User,
    ours: &DeviceKeys,
    root: &Root,
    device_id: &str,
    kids: &[Kid],
    puk: Option<&NewPuk>,
    ctime: i64,
) -> Result<(Vec<Json>, u64, [u8; 32])> {
    let eldest = me
        .eldest
        .as_ref()
        .ok_or_else(|| dev_err("the account has no current sigchain (reset?)"))?;
    let (mut seqno, mut prev) = me
        .tail
        .ok_or_else(|| dev_err("the account has an empty sigchain"))?;
    let a = LinkArgs {
        user: me,
        eldest,
        root,
        ctime,
    };
    let signer = ours.sig.kid();
    let mut sigs = Vec::new();
    if let Some(p) = puk {
        seqno += 1;
        let mut j = a.link(
            "per_user_key",
            &signer,
            seqno,
            &prev,
            json!({
                "encryption_kid": p.keys.dh.kid().to_hex(),
                "generation": p.generation,
                "reverse_sig": null,
                "signing_kid": p.keys.sig.kid().to_hex(),
            }),
            Json::Null,
        );
        let reverse = p.keys.sig.sign_info_v0(go_json(&j)?.as_bytes());
        j["body"]["per_user_key"]["reverse_sig"] = json!(reverse.to_armored());
        let payload = go_json(&j)?;
        prev = crate::crypto::sha256(payload.as_bytes());
        sigs.push(json!({
            "sig": ours.sig.sign_info_v0(payload.as_bytes()).to_armored(),
            "signing_kid": signer.to_hex(),
            "type": "per_user_key",
            "public_keys": {
                "signing": p.keys.sig.kid().to_hex(),
                "encryption": p.keys.dh.kid().to_hex(),
            },
        }));
    }
    seqno += 1;
    let typ = me
        .devices
        .get(device_id)
        .map(|d| d.typ.clone())
        .ok_or_else(|| dev_err("no such device"))?;
    let j = a.link(
        "revoke",
        &signer,
        seqno,
        &prev,
        json!({"kids": kids.iter().map(Kid::to_hex).collect::<Vec<_>>()}),
        json!({"id": device_id, "status": 2, "type": typ}),
    );
    let payload = go_json(&j)?;
    let id = crate::crypto::sha256(payload.as_bytes());
    sigs.push(json!({
        "sig": ours.sig.sign_info_v0(payload.as_bytes()).to_armored(),
        "signing_kid": signer.to_hex(),
        "type": "revoke",
    }));
    Ok((sigs, seqno, id))
}

/// A Merkle root at least as new as `seqno` (`FetchRootFromServerByMinSeqno`).
async fn root_at_least(api: &Api, merkle: &Merkle, seqno: u64) -> Result<Root> {
    for i in 0..10 {
        if i > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        merkle.expire();
        let r = merkle.root(api, crate::merkle::FRESHNESS).await?;
        if r.seqno >= seqno {
            return Ok(r);
        }
    }
    Err(dev_err(
        "the Merkle tree did not reach the downgrade lease's root",
    ))
}

/// Revoke `device_id` (one of `me`'s devices) as our device `ours` (`current` is its id), with
/// `me` and `puks` freshly loaded. With `ek` (a device of our own with ephemeral keys), a new
/// user EK signed by the new per-user key is posted along, boxed for our other devices, as Go
/// does; if that cannot be made the revocation goes ahead without it (devices then make one
/// when they next need it). Returns our updated, verified self (the caller reloads the
/// per-user keys).
#[allow(clippy::too_many_arguments)]
pub async fn revoke<H: EkHost>(
    api: &Api,
    merkle: &Merkle,
    me: &User,
    puks: &PukRing,
    ours: &DeviceKeys,
    current: &str,
    device_id: &str,
    force_self: bool,
    ek: Option<&Ek<'_, H>>,
) -> Result<User> {
    check_revocable(me, current, device_id, force_self)?;
    if !me.is_active_sibkey(&ours.sig.kid()) {
        return Err(dev_err("this device is no longer active"));
    }
    let kids = device_kids(me, device_id);
    let kid_list = kids.iter().map(Kid::to_hex).collect::<Vec<_>>().join(",");
    let lease = api
        .post_form(
            "downgrade/key",
            &[("kids", &kid_list)],
            Auth::Required,
            &[0],
        )
        .await?;
    let lease_id = lease["downgrade_lease_id"]
        .as_str()
        .ok_or_else(|| dev_err("downgrade lease without id"))?
        .to_string();
    let lease_seqno = lease["merkle_seqno"].as_u64().unwrap_or(0);

    let posted = async {
        let root = root_at_least(api, merkle, lease_seqno).await?;
        let puk = if me.puks.is_empty() {
            None
        } else {
            Some(new_puk(me, puks, ours, &kids)?)
        };
        let (sigs, seqno, id) =
            revoke_links(me, ours, &root, device_id, &kids, puk.as_ref(), unix_now())?;
        let mut body = json!({"sigs": sigs, "downgrade_lease_id": lease_id});
        if let Some(p) = &puk {
            body["per_user_key"] = p.server_arg.clone();
        }
        let mut user_ek = None;
        if let (Some(ek), Some(p)) = (ek, &puk) {
            // An EK failure must not stop revoking a lost device.
            if let Ok((Some(u), guard)) = ek
                .user_ek_for_revoke(me, &root, &p.keys.sig, device_id)
                .await
            {
                body["user_ek"] = u.section.clone();
                user_ek = Some((u, guard));
            }
        }
        api.post_json("key/multi", &body, Auth::Required, &[0])
            .await?;
        Ok::<_, Error>((seqno, id, user_ek))
    }
    .await;
    let (seqno, id, user_ek) = match posted {
        Ok(x) => x,
        Err(e) => {
            // Free the lease so a retry is possible (Go's CancelDowngradeLease).
            let _ = api
                .post_form(
                    "downgrade/cancel",
                    &[("downgrade_lease_id", &lease_id)],
                    Auth::Required,
                    &[0],
                )
                .await;
            return Err(e);
        }
    };
    let pin = me.eldest.clone();
    if let (Some(ek), Some((u, _guard))) = (ek, user_ek)
        && device_id != current
    {
        let _ = ek.store_user_ek(u).await;
    }
    let u = wait_for_link(api, merkle, &me.uid, pin.as_ref(), seqno, &id, 30).await?;
    if device_kids(&u, device_id).iter().any(|k| kids.contains(k)) {
        return Err(dev_err("the revoked device still shows as active"));
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::{Device, KeyInfo, PukPublic};

    fn kinfo(kid: &Kid, sibkey: bool, active: bool, t: i64) -> KeyInfo {
        KeyInfo {
            kid: kid.clone(),
            sibkey,
            status: if active {
                KeyStatus::Active
            } else {
                KeyStatus::Revoked
            },
            parent: None,
            delegated_ctime: t,
            revoked_at: (!active).then_some((9, t + 5)),
        }
    }

    fn setup() -> (User, Vec<DeviceKeys>, PukRing) {
        let devs: Vec<DeviceKeys> = (0..3).map(|_| DeviceKeys::generate()).collect();
        let mut u = User {
            uid: "aa".repeat(16),
            username: "alice".into(),
            eldest: Some(devs[0].sig.kid()),
            tail: Some((10, [7; 32])),
            subchain_start: 1,
            ..Default::default()
        };
        for (i, d) in devs.iter().enumerate() {
            let id = format!("d{i}");
            let active = i != 2;
            for (k, sib) in [(d.sig.kid(), true), (d.dh.kid(), false)] {
                u.keys
                    .insert(k.clone(), kinfo(&k, sib, active, 100 + i as i64));
                u.kid_to_device.insert(k, id.clone());
            }
            u.devices.insert(
                id.clone(),
                Device {
                    id,
                    name: format!("dev {i}"),
                    typ: "desktop".into(),
                    status: 1,
                },
            );
        }
        let seed = [5u8; 32];
        let p = PukKeys::from_seed(&seed);
        u.puks.insert(
            1,
            PukPublic {
                generation: 1,
                sig_kid: p.sig.kid(),
                enc_kid: p.dh.kid(),
                seqno: 3,
                signed_by: devs[0].sig.kid(),
            },
        );
        let mut ring = PukRing::default();
        ring.keys.insert(1, p);
        (u, devs, ring)
    }

    #[test]
    fn listing_and_checks() {
        let (u, _, _) = setup();
        let l = list(
            &u,
            "d0",
            &HashMap::from([("d0".into(), 500), ("d2".into(), 9)]),
        );
        assert_eq!(
            l.iter()
                .map(|d| (d.id.as_str(), d.active))
                .collect::<Vec<_>>(),
            [("d1", true), ("d0", true), ("d2", false)]
        );
        assert!(l[1].current && l[1].last_used == Some(500));
        assert_eq!(l[2].last_used, None);
        assert_eq!(l[2].revoked, Some(107));
        assert!(check_revocable(&u, "d0", "d1", false).is_ok());
        assert!(check_revocable(&u, "d0", "d0", false).is_err());
        assert!(check_revocable(&u, "d0", "d0", true).is_ok());
        assert!(check_revocable(&u, "d0", "d2", false).is_err());
        let mut one = u.clone();
        one.keys
            .values_mut()
            .filter(|k| one.kid_to_device[&k.kid] == "d1")
            .for_each(|k| k.status = KeyStatus::Revoked);
        assert!(check_revocable(&one, "d0", "d0", true).is_err());
    }

    #[test]
    fn puk_rotation_and_links() {
        let (u, devs, ring) = setup();
        let kids = device_kids(&u, "d1");
        assert_eq!(kids, [devs[1].sig.kid(), devs[1].dh.kid()]);
        let p = new_puk(&u, &ring, &devs[0], &kids).unwrap();
        assert_eq!(p.generation, 2);
        // One box, for d0 only (d1 is being revoked, d2 is revoked), opened by d0.
        let boxes = p.server_arg["boxes"].as_array().unwrap();
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0]["receiver_kid"], devs[0].dh.kid().to_hex());
        let nei = NaclEncryptionInfo::from_armored(boxes[0]["box"].as_str().unwrap()).unwrap();
        let seed = nei.open(&devs[0].dh).unwrap();
        assert_eq!(
            PukKeys::from_seed(&seed.as_slice().try_into().unwrap())
                .sig
                .kid(),
            p.keys.sig.kid()
        );
        // prev opens to the old seed with the new prev key (what puk::import walks).
        let prev = crate::crypto::b64_decode(p.server_arg["prev"].as_str().unwrap()).unwrap();
        let v = msgpack::decode(&prev).unwrap();
        let a = v.as_array().unwrap();
        let nonce: [u8; 24] = msgpack::as_array(&a[1]).unwrap();
        let old = crate::crypto::secretbox_open(
            &p.keys.prev_key,
            &nonce,
            &msgpack::as_bytes(&a[2]).unwrap(),
        )
        .unwrap();
        assert_eq!(old.as_slice(), [5u8; 32]);

        let root = Root {
            seqno: 42,
            hash_meta: [1; 32],
            ctime: 1000,
            root_hash: [2; 64],
            legacy_uid_root: None,
            skips: Default::default(),
            pvl_hash: None,
            proof_services_hash: None,
        };
        let (sigs, seqno, id) =
            revoke_links(&u, &devs[0], &root, "d1", &kids, Some(&p), 1234).unwrap();
        assert_eq!(seqno, 12);
        assert_eq!(sigs.len(), 2);
        // Both links verify under our device key and chain from the tail.
        let mut prev = [7u8; 32];
        for (i, s) in sigs.iter().enumerate() {
            let info =
                crate::crypto::NaclSigInfo::from_armored(s["sig"].as_str().unwrap()).unwrap();
            assert_eq!(info.kid, devs[0].sig.kid());
            let payload = info.verify().unwrap().to_vec();
            let j: Json = serde_json::from_slice(&payload).unwrap();
            assert_eq!(j["seqno"], 11 + i as u64);
            assert_eq!(j["prev"], hex::encode(prev));
            assert_eq!(j["body"]["merkle_root"]["seqno"], 42);
            prev = crate::crypto::sha256(&payload);
            if i == 0 {
                assert!(j["body"].get("device").is_none());
                assert_eq!(j["body"]["per_user_key"]["generation"], 2);
                // The reverse sig signs the link with reverse_sig null.
                let mut fwd = j.clone();
                fwd["body"]["per_user_key"]["reverse_sig"] = Json::Null;
                let rs = crate::crypto::NaclSigInfo::from_armored(
                    j["body"]["per_user_key"]["reverse_sig"].as_str().unwrap(),
                )
                .unwrap();
                assert_eq!(rs.kid, p.keys.sig.kid());
                assert_eq!(rs.verify().unwrap(), go_json(&fwd).unwrap().as_bytes());
            } else {
                assert_eq!(
                    j["body"]["revoke"]["kids"],
                    json!([devs[1].sig.kid().to_hex(), devs[1].dh.kid().to_hex()])
                );
                assert_eq!(
                    j["body"]["device"],
                    json!({"id": "d1", "status": 2, "type": "desktop"})
                );
            }
        }
        assert_eq!(prev, id);
    }
}
