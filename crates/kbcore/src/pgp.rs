//! The OpenPGP pieces old sigchains need (identify.md §1): PGP public keys from a user's key
//! bundles, their Keybase KIDs, and verification of PGP-signed sigchain links and proofs.

use crate::crypto::{Kid, sha256};
use crate::error::{Error, Result};
use pgp::composed::{Deserializable, Message, SignedPublicKey};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, VerifyingKey};
use std::io::Read;

fn pgp_err(m: impl std::fmt::Display) -> Error {
    Error::Chain(format!("PGP: {m}"))
}

/// At most this many PGP parses/verifications (RSA, decompression) run at once, each on a
/// blocking thread rather than an async worker.
static WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// Run expensive PGP work `f` on a bounded blocking worker.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    let permit = WORKERS
        .acquire()
        .await
        .map_err(|_| pgp_err("workers closed"))?;
    // The permit goes with the work: a cancelled caller does not free it while it still runs.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| pgp_err(format!("worker failed: {e}")))
}

/// Signed data larger than this is refused whatever the caller expects.
pub const MAX_SIGNED: usize = 1 << 20;

/// A PGP public key (one bundle version) with its Keybase KID.
#[derive(Clone, Debug)]
pub struct PgpKey {
    pub kid: Kid,
    /// Lowercase hex fingerprint of the primary key.
    pub fingerprint: String,
    key: SignedPublicKey,
    /// Indexes of the subkeys that may sign for the primary key: bound by a valid subkey
    /// binding signature that marks them signing-capable, with a valid back-signature (primary
    /// key binding) by the subkey, and not revoked. Others are never used to verify.
    signing_subkeys: Vec<usize>,
}

impl PgpKey {
    /// Parse an armored public key block. Subkeys are checked here (see `signing_subkeys`):
    /// the bundle is served by the server, and only the primary key is bound by the KID.
    pub fn parse(armored: &str) -> Result<PgpKey> {
        let (key, _) = SignedPublicKey::from_string(armored).map_err(pgp_err)?;
        let kid = kid_of(&key)?;
        let fingerprint = hex::encode(key.fingerprint().as_bytes());
        let signing_subkeys = signing_subkeys(&key);
        Ok(PgpKey {
            kid,
            fingerprint,
            key,
            signing_subkeys,
        })
    }

    /// The fingerprint as the official client prints it (`94AA 3A5B ...`).
    pub fn display_fingerprint(&self) -> String {
        let up = self.fingerprint.to_uppercase();
        up.as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn signing_subkeys(key: &SignedPublicKey) -> Vec<usize> {
    use pgp::packet::SignatureType;
    key.public_subkeys
        .iter()
        .enumerate()
        .filter(|(_, sk)| {
            // Every binding signature on it must be valid (back-signatures included).
            sk.verify_bindings(&key.primary_key).is_ok()
                && sk.signatures.iter().any(|sig| {
                    sig.typ() == Some(SignatureType::SubkeyBinding) && sig.key_flags().sign()
                })
                && !sk
                    .signatures
                    .iter()
                    .any(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation))
        })
        .map(|(i, _)| i)
        .collect()
}

/// `PGPKeyBundle.GetBinaryKID`: `0x01 || algo || SHA256(public key packet body after version,
/// creation time and algorithm) || 0x0a`.
fn kid_of(key: &SignedPublicKey) -> Result<Kid> {
    let mut body = Vec::new();
    key.primary_key.to_writer(&mut body).map_err(pgp_err)?;
    if body.len() < 7 || body[0] != 4 {
        return Err(pgp_err("only version 4 keys are supported"));
    }
    let mut kid = vec![0x01, u8::from(key.primary_key.algorithm())];
    kid.extend_from_slice(&sha256(&body[6..]));
    kid.push(0x0a);
    Kid::from_bytes(kid)
}

/// `armor.Decode` of a PGP message: the binary body the sig id is computed over.
pub fn dearmor(armored: &str) -> Result<Vec<u8>> {
    let mut d = pgp::armor::Dearmor::new(std::io::BufReader::new(armored.trim().as_bytes()));
    let mut out = Vec::new();
    d.read_to_end(&mut out).map_err(pgp_err)?;
    if out.is_empty() {
        return Err(pgp_err("empty armored message"));
    }
    Ok(out)
}

/// Verify an armored, signed PGP message against any of `keys` (primary keys or their bound
/// signing subkeys, as Go's `VerifyString` does by issuer) and return the signed literal data,
/// which may be at most `max_len` bytes (decompression stops past it). Blocking: call through
/// [`blocking`] from async code.
pub fn verify(armored: &str, keys: &[&PgpKey], max_len: usize) -> Result<Vec<u8>> {
    let max_len = max_len.min(MAX_SIGNED);
    let body = dearmor(armored)?;
    let msg = Message::from_bytes(&body[..]).map_err(pgp_err)?;
    let mut msg = msg.decompress().map_err(pgp_err)?;
    if !msg.is_signed() {
        return Err(pgp_err("message is not signed"));
    }
    let mut data = Vec::new();
    (&mut msg)
        .take(max_len as u64 + 1)
        .read_to_end(&mut data)
        .map_err(pgp_err)?;
    if data.len() > max_len {
        return Err(pgp_err("signed data is larger than expected"));
    }
    for k in keys {
        let mut candidates: Vec<&dyn VerifyingKey> = vec![&k.key.primary_key];
        candidates.extend(
            k.signing_subkeys
                .iter()
                .map(|&i| &k.key.public_subkeys[i].key as &dyn VerifyingKey),
        );
        if candidates.iter().any(|c| msg.verify(*c).is_ok()) {
            return Ok(data);
        }
    }
    Err(pgp_err("signature does not verify with the user's PGP key"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as Json;

    fn fixture() -> Json {
        serde_json::from_str(include_str!("../tests/data/pgp/chris_links.json")).unwrap()
    }

    /// Real data: chris's PGP key bundles and PGP-signed links (a self-sig, a revoke, a sibkey).
    #[test]
    fn chris_kid_and_links() {
        let f = fixture();
        let keys: Vec<PgpKey> = f["pgp_bundles"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|b| PgpKey::parse(b.as_str().unwrap()).ok())
            .collect();
        let want = "0101d49265e97c636dbffa62070f29e07bdee44aca90b0eaa1645cc29fe5320f8a6f0a";
        let key = keys
            .iter()
            .find(|k| k.kid.to_hex() == want)
            .expect("eldest KID");
        assert_eq!(key.fingerprint, "94aa3a5bdbd40ea549cabaf9fbc07d6a97016cb3");
        assert_eq!(&key.display_fingerprint()[..9], "94AA 3A5B");
        for l in f["links"].as_array().unwrap() {
            let sig = l["sig"].as_str().unwrap();
            let data = verify(sig, &[key], MAX_SIGNED).unwrap();
            assert_eq!(data, l["payload_json"].as_str().unwrap().as_bytes());
            assert!(dearmor(sig).unwrap().len() > 100);
        }
        // Another payload does not verify.
        let other: Vec<&PgpKey> = keys.iter().filter(|k| k.kid.to_hex() != want).collect();
        let sig = f["links"][0]["sig"].as_str().unwrap();
        assert!(other.is_empty() || verify(sig, &other, MAX_SIGNED).is_err());
        // Data larger than expected is refused.
        assert!(verify(sig, &[key], 10).is_err());
    }

    /// A fresh key with a signing subkey (bound, with a back-signature).
    fn donor_key() -> SignedPublicKey {
        use pgp::composed::{KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
        let mut rng = rand::thread_rng();
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("donor <donor@example.com>".into())
            .subkey(
                SubkeyParamsBuilder::default()
                    .key_type(KeyType::Ed25519Legacy)
                    .can_sign(true)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        params.generate(&mut rng).unwrap().to_public_key()
    }

    /// A subkey taken from another key (its binding is by that key's primary) is never a
    /// candidate, though the primary key, hence the KID, is unchanged.
    #[test]
    fn foreign_subkeys_are_not_used() {
        let f = fixture();
        let keys: Vec<PgpKey> = f["pgp_bundles"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|b| PgpKey::parse(b.as_str().unwrap()).ok())
            .collect();
        let mut subkeys = 0;
        for k in &keys {
            assert!(
                k.signing_subkeys
                    .iter()
                    .all(|&i| i < k.key.public_subkeys.len())
            );
            subkeys += k.key.public_subkeys.len();
        }
        assert!(subkeys > 0, "fixture has subkeys");
        let victim = &keys[0];
        let donor = donor_key();
        assert_eq!(
            signing_subkeys(&donor),
            vec![0],
            "the donor's own subkey is bound"
        );
        let mut forged = victim.key.clone();
        let n = forged.public_subkeys.len();
        forged
            .public_subkeys
            .extend(donor.public_subkeys.iter().cloned());
        assert_eq!(kid_of(&forged).unwrap(), victim.kid);
        assert!(signing_subkeys(&forged).iter().all(|&i| i < n));
    }
}
