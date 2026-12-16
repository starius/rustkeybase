//! The Keybase password's local key security (LKS) material, as Go's passphrase login gets it
//! (`libkb/passphrase_login.go`, `pdpka.go`, `passphrase_stream.go`; docs/protocol/kex2.md
//! §6.2): `getsalt`, the triplesec v3 scrypt stretch into a passphrase stream, and a PDPKA
//! `login` that the server accepts only for the right password and that tells the current
//! passphrase generation. Only the LKS client half (`stream[96..128]`) and that generation are
//! kept; the password, the rest of the stream and the session the login made are dropped.
//! Nothing here is logged.

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{SigningKey, b64_decode, b64_encode, random_bytes, secret32};
use crate::error::{Error, Result};
use crate::kex2::provisionee::Lks;
use serde_json::json;
use zeroize::Zeroizing;

/// `SCBadLoginUserNotFound`, `SCBadLoginPassword`.
const SC_BAD_LOGIN_USER_NOT_FOUND: i64 = 203;
const SC_BAD_LOGIN_PASSWORD: i64 = 204;
/// What Go says about a wrong password (`pplPost`).
pub const BAD_PASSWORD: &str = "Invalid password. Server rejected login attempt.";
/// triplesec v3 `DkLen` (2 MAC keys of 48 and 3 cipher keys of 32 bytes): the passphrase
/// stream follows it in the scrypt output (`StretchPassphrase`, `DeriveKey(extraLen)`).
const TRIPLESEC_V3_DKLEN: usize = 2 * 48 + 3 * 32;
/// `extraLen`: pwh, eddsa, dh, lks (32 bytes each).
pub const STREAM_LEN: usize = 128;
const PWH: usize = 0;
const EDDSA: usize = 32;
const DH: usize = 64;
const LKS: usize = 96;

fn err(m: impl std::fmt::Display) -> Error {
    Error::Device(m.to_string())
}

/// `StretchPassphrase`: scrypt(password, salt, N=2^15, r=8, p=1) past triplesec v3's keys.
/// Blocking (32 MiB, a fraction of a second).
pub fn stretch(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; STREAM_LEN]>> {
    if salt.len() != 16 {
        return Err(err("the server sent a bad password salt"));
    }
    // `len` only matters to the password-hash API; the output length is the buffer's.
    let params = scrypt::Params::new(15, 8, 1, 32).map_err(err)?;
    let mut out = Zeroizing::new(vec![0u8; TRIPLESEC_V3_DKLEN + STREAM_LEN]);
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut out).map_err(err)?;
    let mut s = Zeroizing::new([0u8; STREAM_LEN]);
    s.copy_from_slice(&out[TRIPLESEC_V3_DKLEN..]);
    Ok(s)
}

/// `computePDPKA`: an `auth` statement over the login session, signed by the Ed25519 key
/// whose seed is `seed` (armored NaclSigInfo).
fn pdpka(seed: &[u8], username: &str, login_session: &[u8], ctime: i64) -> Result<String> {
    let seed = secret32(seed).ok_or_else(|| err("bad passphrase stream"))?;
    let key = SigningKey::from_seed(&seed);
    let nonce: [u8; 16] = random_bytes();
    // `authPayload` (encoding/json in struct order, which is sorted here too).
    let payload = json!({
        "body": {
            "auth": {"nonce": hex::encode(nonce), "session": b64_encode(login_session)},
            "key": {"host": "keybase.io", "kid": key.kid().to_hex(), "username": username},
            "type": "auth",
            "version": 1,
        },
        "ctime": ctime,
        "expire_in": 24 * 60 * 60,
        "tag": "signature",
    });
    let payload = crate::provision::go_json(&payload)?;
    Ok(key.sign_info_v0(payload.as_bytes()).to_armored())
}

/// Whether the account has a random password nobody knows (`user/has_random_pw`): it was made
/// on a phone or with a paper key, and no password was ever set.
pub async fn has_random_password(api: &Api) -> Result<bool> {
    let r = api
        .get_json("user/has_random_pw", &[], Auth::Required, &[SC_OK])
        .await?;
    r["random_pw"]
        .as_bool()
        .ok_or_else(|| err("the server did not say whether the password is set"))
}

/// Go's `fetchLKS` (`engine/common.go`): the LKS client half the server keeps sealed to the
/// encryption key `enc` (`GET passphrase/recover?kid=`), and its passphrase generation. The
/// server has one for every device and paper key whose `device/update` posted it (Go's
/// `PostDeviceLKS`), re-sealed at every password change (`passphrase/replace`). Paper-key
/// provisioning reads it with the paper key's encryption key; any device with its own.
pub async fn recover_lks(api: &Api, enc: &crate::crypto::DhKey) -> Result<Lks> {
    let kid = enc.kid().to_hex();
    let r = api
        .get_json("passphrase/recover", &[("kid", kid.as_str())], Auth::Required, &[SC_OK])
        .await?;
    let ctext = r["ctext"]
        .as_str()
        .ok_or_else(|| err("the server sent no key-storage secret"))?;
    let generation = r["passphrase_generation"]
        .as_i64()
        .filter(|g| *g >= 1)
        .ok_or_else(|| err("the server sent no passphrase generation"))?;
    let opened = crate::crypto::NaclEncryptionInfo::from_armored(ctext.trim())?
        .open(enc)
        .map_err(|_| err("cannot open the key-storage secret"))?;
    let client_half = secret32(&opened)
        .filter(|h| h.iter().any(|b| *b != 0))
        .ok_or_else(|| err("the server sent a bad key-storage secret"))?;
    Ok(Lks {
        client_half,
        generation,
    })
}

/// Check `password` for `username` (uid `uid`) with the server, as Go's passphrase login does,
/// and return its LKS client half and the current passphrase generation. A wrong password fails
/// with [`BAD_PASSWORD`].
pub async fn lks_from_password(username: &str, uid: &str, password: &str) -> Result<Lks> {
    let api = Api::new()?;
    let r = api
        .get_json(
            "getsalt",
            &[("email_or_username", username), ("pdpka_login", "1")],
            Auth::None,
            &[SC_OK],
        )
        .await?;
    let salt = r["salt"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .ok_or_else(|| err("the server sent no password salt"))?;
    let pw = Zeroizing::new(password.to_string());
    let stream = tokio::task::spawn_blocking(move || stretch(&pw, &salt))
        .await
        .map_err(|e| err(format!("key derivation task: {e}")))??;
    // The session the login made is not used (Go keeps it; we have our own).
    let l = login_with_stream(&api, username, uid, &stream).await?;
    Ok(l.lks)
}

/// A passphrase login's result: the session it made (token and CSRF token) and the LKS part.
pub struct StreamLogin {
    pub token: Zeroizing<String>,
    pub csrf: Zeroizing<String>,
    pub lks: Lks,
}

/// Go's passphrase login (`pplPost`) with an already stretched passphrase stream: a fresh
/// `login_session` from `getsalt`, then `login` with PDPKA4/5 signed by the stream's keys.
/// The server must log in `uid`.
pub async fn login_with_stream(
    api: &Api,
    username: &str,
    uid: &str,
    stream: &[u8; STREAM_LEN],
) -> Result<StreamLogin> {
    let r = api
        .get_json(
            "getsalt",
            &[("email_or_username", username), ("pdpka_login", "1")],
            Auth::None,
            &[SC_OK],
        )
        .await?;
    let session = r["login_session"]
        .as_str()
        .and_then(|s| b64_decode(s).ok())
        .ok_or_else(|| err("the server sent no login session"))?;
    let now = crate::provision::unix_now();
    let p5 = pdpka(&stream[EDDSA..DH], username, &session, now)?;
    let p4 = pdpka(&stream[PWH..EDDSA], username, &session, now)?;
    let r = api
        .post_form(
            "login",
            &[("email_or_username", username), ("pdpka4", &p4), ("pdpka5", &p5)],
            Auth::None,
            &[SC_OK, SC_BAD_LOGIN_PASSWORD, SC_BAD_LOGIN_USER_NOT_FOUND],
        )
        .await?;
    match r["status"]["code"].as_i64() {
        Some(SC_OK) => {}
        Some(SC_BAD_LOGIN_PASSWORD) => return Err(err(BAD_PASSWORD)),
        _ => return Err(err("the server does not know this user")),
    }
    if r["uid"].as_str() != Some(uid) {
        return Err(err("the server logged in another user"));
    }
    let generation = r["me"]["basics"]["passphrase_generation"]
        .as_i64()
        .filter(|g| *g >= 1)
        .ok_or_else(|| err("the server sent no passphrase generation"))?;
    let client_half = secret32(&stream[LKS..]).ok_or_else(|| err("bad passphrase stream"))?;
    let text = |k: &str| {
        r[k].as_str()
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_string()))
            .ok_or_else(|| err("the server sent no session"))
    };
    Ok(StreamLogin {
        token: text("session")?,
        csrf: text("csrf_token")?,
        lks: Lks {
            client_half,
            generation,
        },
    })
}

/// The password hash (`pwh`, `stream[0..32]`) a sign-up registers.
pub fn pwh(stream: &[u8; STREAM_LEN]) -> &[u8] {
    &stream[PWH..EDDSA]
}

/// `PDPKA5KID`: the KID of the Ed25519 key whose seed is `stream[32..64]`.
pub fn pdpka5_kid(stream: &[u8; STREAM_LEN]) -> Result<crate::crypto::Kid> {
    let seed = secret32(&stream[EDDSA..DH]).ok_or_else(|| err("bad passphrase stream"))?;
    Ok(SigningKey::from_seed(&seed).kid())
}

/// The LKS client half (`stream[96..128]`).
pub fn lks_client_half(stream: &[u8; STREAM_LEN]) -> Zeroizing<[u8; 32]> {
    secret32(&stream[LKS..]).expect("32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recovery_requests_the_own_key_and_opens_only_its_current_secret() {
        use crate::crypto::{DhKey, NaclEncryptionInfo};
        use serde_json::json;
        let recipient = DhKey::from_secret(&[7; 32]);
        let ctext = NaclEncryptionInfo::seal(&[19; 32], &DhKey::generate(), &recipient.kid()).unwrap().to_armored();
        let (api, server) = crate::test_http::serve(vec![json!({
            "status": {"code": 0}, "ctext": ctext, "passphrase_generation": 4,
        })]).await;
        let lks = recover_lks(&api, &recipient).await.unwrap();
        assert_eq!(*lks.client_half, [19; 32]);
        assert_eq!(lks.generation, 4);
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].target, format!("/_/api/1.0/passphrase/recover.json?kid={}", recipient.kid().to_hex()));
        assert_eq!(requests[0].headers["x-keybase-session"], "mock-token");
    }

    #[tokio::test]
    async fn recovery_rejects_malformed_wrong_recipient_and_empty_key_material() {
        use crate::crypto::{DhKey, NaclEncryptionInfo};
        use serde_json::json;
        let recipient = DhKey::from_secret(&[7; 32]);
        let other = DhKey::from_secret(&[8; 32]);
        let seal = |data: &[u8], key: &DhKey| NaclEncryptionInfo::seal(data, &DhKey::generate(), &key.kid()).unwrap().to_armored();
        let valid = seal(&[19; 32], &recipient);
        for reply in [
            json!({"status":{"code":0}, "ctext":valid, "passphrase_generation":0}),
            json!({"status":{"code":0}, "ctext":valid, "passphrase_generation":-1}),
            json!({"status":{"code":0}, "ctext":valid, "passphrase_generation":"4"}),
            json!({"status":{"code":0}, "passphrase_generation":4}),
            json!({"status":{"code":0}, "ctext":"invalid armor", "passphrase_generation":4}),
            json!({"status":{"code":0}, "ctext":seal(&[19; 32], &other), "passphrase_generation":4}),
            json!({"status":{"code":0}, "ctext":seal(&[19; 31], &recipient), "passphrase_generation":4}),
            json!({"status":{"code":0}, "ctext":seal(&[0; 32], &recipient), "passphrase_generation":4}),
            json!({"status":{"code":202}, "ctext":valid, "passphrase_generation":4}),
        ] {
            let (api, server) = crate::test_http::serve(vec![reply]).await;
            assert!(recover_lks(&api, &recipient).await.is_err());
            assert_eq!(server.await.unwrap().len(), 1);
        }
    }

    /// The passphrase stream of `StretchPassphrase` (Go: `NewSecureTriplesec(pw, salt)` then
    /// `DeriveKey(extraLen)`), checked against Python's hashlib.scrypt with the same inputs.
    #[test]
    fn stream_is_the_tail_of_triplesec_v3_scrypt() {
        let s = stretch("testpassword123", &[0x11; 16]).unwrap();
        assert_eq!(hex::encode(&s[..]), STREAM);
        assert!(stretch("x", &[1; 15]).is_err());
    }
    const STREAM: &str =
        "398284d2b9535d84e9d4ce8b41797d8caca3a2d159a357a2d79486f91f1b222dd82d3606db3405817c14e77f93f8f36e739888ff0e0c6711b652131c7b70c5ccaca63e91936a2494555fdf69ead9e3c82a6758337057cb4ee8b9c529f45d588e37b4c34a5737ac0d05b5407193fa8ebc996d7ed6c2f63e890bc55ebf8fdc574e";

    #[test]
    fn pdpka_is_a_signed_auth_statement() {
        let seed = [3u8; 32];
        let a = pdpka(&seed, "alice", b"session!", 1234).unwrap();
        let s = crate::crypto::NaclSigInfo::from_armored(&a).unwrap();
        assert_eq!(s.kid, SigningKey::from_seed(&seed).kid());
        let j: serde_json::Value = serde_json::from_slice(s.verify().unwrap()).unwrap();
        assert_eq!(j["body"]["auth"]["session"], b64_encode(b"session!"));
        assert_eq!(j["body"]["key"]["username"], "alice");
        assert_eq!(j["body"]["type"], "auth");
        assert_eq!(j["ctime"], 1234);
    }
}
