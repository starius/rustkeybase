//! Per-user keys: fetch the secret boxes, open them with our device DH key, walk the prev chain and check
//! every generation against the sigchain's `per_user_key` links (auth-keys.md §5).

use crate::api::{Api, Auth};
use crate::crypto::{DhKey, NaclEncryptionInfo, PukKeys, b64_decode, secretbox_open};
use crate::error::{Error, Result};
use crate::msgpack;
use crate::user::User;
use serde_json::Value as Json;
use std::collections::BTreeMap;

fn puk_err(m: impl std::fmt::Display) -> Error {
    Error::Puk(m.to_string())
}

/// All PUK generations 1..=latest.
#[derive(Clone, Default)]
pub struct PukRing {
    pub keys: BTreeMap<u32, PukKeys>,
}

impl PukRing {
    pub fn latest(&self) -> Option<(u32, &PukKeys)> {
        self.keys.iter().next_back().map(|(g, k)| (*g, k))
    }
    pub fn get(&self, generation: u32) -> Option<&PukKeys> {
        self.keys.get(&generation)
    }
}

/// `GET key/fetch_per_user_key_secrets` for all generations, then [`import`].
pub async fn fetch(api: &Api, user: &User, device_id: &str, ours: &DhKey) -> Result<PukRing> {
    let args = [("generation", "0"), ("device_id", device_id)];
    let reply = api
        .get_json(
            "key/fetch_per_user_key_secrets",
            &args,
            Auth::Required,
            &[0],
        )
        .await?;
    import(&reply, user, ours)
}

fn check_public(user: &User, generation: u32, keys: &PukKeys) -> Result<()> {
    let p = user
        .puks
        .get(&generation)
        .ok_or_else(|| puk_err(format!("no sigchain link for generation {generation}")))?;
    if p.sig_kid != keys.sig.kid() || p.enc_kid != keys.dh.kid() {
        return Err(puk_err(format!(
            "generation {generation} does not match the sigchain"
        )));
    }
    Ok(())
}

/// Open and verify a `fetch_per_user_key_secrets` reply against the verified `user`.
pub fn import(reply: &Json, user: &User, ours: &DhKey) -> Result<PukRing> {
    let mut ring = PukRing::default();
    let Some(latest) = user.latest_puk().map(|p| p.generation) else {
        return Ok(ring); // no PUK yet
    };
    let b = reply
        .get("box")
        .filter(|b| !b.is_null())
        .ok_or_else(|| puk_err("server sent no box"))?;
    let generation = b["generation"]
        .as_u64()
        .ok_or_else(|| puk_err("box without generation"))?;
    if generation != latest as u64 {
        return Err(puk_err(format!(
            "box generation {generation}, sigchain has {latest}"
        )));
    }
    if b["receiver_kid"].as_str() != Some(ours.kid().to_hex().as_str()) {
        return Err(puk_err("box is for another device key"));
    }
    let nei = NaclEncryptionInfo::from_armored(
        b["box"]
            .as_str()
            .ok_or_else(|| puk_err("box without ciphertext"))?,
    )?;
    if !user.all_enc_subkeys().any(|k| *k == nei.sender) {
        return Err(puk_err(format!(
            "box sender {} is not one of the user's device keys",
            nei.sender
        )));
    }
    let seed: [u8; 32] = nei
        .open(ours)?
        .as_slice()
        .try_into()
        .map_err(|_| puk_err("PUK seed is not 32 bytes"))?;
    let mut keys = PukKeys::from_seed(&seed);
    check_public(user, latest, &keys)?;

    let prevs: BTreeMap<u64, &str> = reply["prevs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p["generation"].as_u64()?, p["ctext"].as_str()?)))
        .collect();
    for g in (1..latest).rev() {
        let ctext = prevs
            .get(&(g as u64))
            .ok_or_else(|| puk_err(format!("missing prev for generation {g}")))?;
        let v = msgpack::decode(&b64_decode(ctext)?)?;
        let a = v
            .as_array()
            .filter(|a| a.len() == 3)
            .ok_or_else(|| puk_err("prev is not [v, nonce, sealed]"))?;
        if a[0].as_u64() != Some(1) {
            return Err(puk_err("unknown prev version"));
        }
        let nonce: [u8; 24] = msgpack::as_array(&a[1])?;
        let sealed = msgpack::as_bytes(&a[2])?;
        let opened = secretbox_open(&keys.prev_key, &nonce, &sealed)?;
        let seed: [u8; 32] = opened
            .as_slice()
            .try_into()
            .map_err(|_| puk_err("prev seed is not 32 bytes"))?;
        let prev = PukKeys::from_seed(&seed);
        check_public(user, g, &prev)?;
        ring.keys.insert(g + 1, std::mem::replace(&mut keys, prev));
    }
    ring.keys.insert(1, keys);
    Ok(ring)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{b64_encode, secretbox_seal};
    use crate::msgpack::{Value, bin};
    use crate::user::{KeyInfo, KeyStatus, PukPublic};

    fn setup() -> (User, DhKey, Json) {
        let (sender, ours) = (DhKey::from_secret(&[5; 32]), DhKey::from_secret(&[6; 32]));
        let mut user = User::default();
        for k in [sender.kid(), ours.kid()] {
            let info = KeyInfo {
                kid: k.clone(),
                sibkey: false,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: 0,
                revoked_at: None,
            };
            user.keys.insert(k, info);
        }
        let (g1, g2) = (PukKeys::from_seed(&[1; 32]), PukKeys::from_seed(&[2; 32]));
        for (g, k) in [(1, &g1), (2, &g2)] {
            let p = PukPublic {
                generation: g,
                sig_kid: k.sig.kid(),
                enc_kid: k.dh.kid(),
                seqno: g as u64,
                signed_by: sender.kid(),
            };
            user.puks.insert(g, p);
        }
        let b = NaclEncryptionInfo::seal(&[2; 32], &sender, &ours.kid()).unwrap();
        let nonce = [9u8; 24];
        let prev = msgpack::encode(&Value::Array(vec![
            Value::from(1),
            bin(nonce.to_vec()),
            bin(secretbox_seal(&g2.prev_key, &nonce, &[1; 32])),
        ]));
        let reply = serde_json::json!({
            "status": {"code": 0},
            "box": {"generation": 2, "box": b.to_armored(), "receiver_kid": ours.kid().to_hex()},
            "prevs": [{"generation": 1, "ctext": b64_encode(&prev)}],
        });
        (user, ours, reply)
    }

    #[test]
    fn import_walks_prev_chain() {
        let (user, ours, reply) = setup();
        let ring = import(&reply, &user, &ours).unwrap();
        assert_eq!(ring.keys.len(), 2);
        assert_eq!(*ring.get(1).unwrap().seed, [1; 32]);
        assert_eq!(ring.latest().unwrap().0, 2);
    }

    #[test]
    fn import_rejects_bad_inputs() {
        let (user, ours, reply) = setup();
        let mut no_prev = reply.clone();
        no_prev["prevs"] = serde_json::json!([]);
        assert!(import(&no_prev, &user, &ours).is_err());

        let mut wrong_chain = user.clone();
        wrong_chain.puks.get_mut(&1).unwrap().enc_kid = ours.kid();
        assert!(import(&reply, &wrong_chain, &ours).is_err());

        let mut unknown_sender = user.clone();
        unknown_sender.keys.retain(|k, _| *k == ours.kid());
        assert!(import(&reply, &unknown_sender, &ours).is_err());

        assert!(import(&reply, &user, &DhKey::from_secret(&[7; 32])).is_err());
    }
}
