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

/// A PGP public key (one bundle version) with its Keybase KID.
#[derive(Clone, Debug)]
pub struct PgpKey {
    pub kid: Kid,
    /// Lowercase hex fingerprint of the primary key.
    pub fingerprint: String,
    key: SignedPublicKey,
}

impl PgpKey {
    /// Parse an armored public key block.
    pub fn parse(armored: &str) -> Result<PgpKey> {
        let (key, _) = SignedPublicKey::from_string(armored).map_err(pgp_err)?;
        let kid = kid_of(&key)?;
        let fingerprint = hex::encode(key.fingerprint().as_bytes());
        Ok(PgpKey {
            kid,
            fingerprint,
            key,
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

/// Verify an armored, signed PGP message against any of `keys` (primary keys or their
/// subkeys, as Go's `VerifyString` does by issuer) and return the signed literal data.
pub fn verify(armored: &str, keys: &[&PgpKey]) -> Result<Vec<u8>> {
    let body = dearmor(armored)?;
    let msg = Message::from_bytes(&body[..]).map_err(pgp_err)?;
    let mut msg = msg.decompress().map_err(pgp_err)?;
    if !msg.is_signed() {
        return Err(pgp_err("message is not signed"));
    }
    let data = msg.as_data_vec().map_err(pgp_err)?;
    for k in keys {
        let mut candidates: Vec<&dyn VerifyingKey> = vec![&k.key.primary_key];
        candidates.extend(
            k.key
                .public_subkeys
                .iter()
                .map(|s| &s.key as &dyn VerifyingKey),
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
            let data = verify(sig, &[key]).unwrap();
            assert_eq!(data, l["payload_json"].as_str().unwrap().as_bytes());
            assert!(dearmor(sig).unwrap().len() > 100);
        }
        // Another payload does not verify.
        let other: Vec<&PgpKey> = keys.iter().filter(|k| k.kid.to_hex() != want).collect();
        let sig = f["links"][0]["sig"].as_str().unwrap();
        assert!(other.is_empty() || verify(sig, &other).is_err());
    }
}
