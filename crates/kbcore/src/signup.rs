//! Creating an account and paper keys, as the official client (docs/protocol/signup.md):
//! username rules and availability, the invitation bypass, the random password, `POST signup`,
//! the eldest device's `key/multi` (eldest, subkey and per-user-key links), the LKS
//! `device/update`, and paper-key phrases. Orchestration (vault staging, recovery, checks on
//! the Merkle-anchored chain) is in `client/signup.rs`. Nothing here is logged.

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{
    DeviceKeys, DhKey, Kid, NaclEncryptionInfo, PukKeys, random_bytes, sha256,
};
use crate::error::{Error, Result};
use crate::merkle::Root;
use crate::passphrase::{self, STREAM_LEN};
use crate::provision::{self, LinkArgs, NewDevice, SignedLink, go_json};
use crate::user::{User, uid_from_username};
use base64::Engine;
use serde_json::{Value as Json, json};
use zeroize::Zeroizing;

/// The official client's Acceptable Use Policy, accepted before signing up.
pub const AUP_URL: &str = "https://keybase.io/docs/acceptable-use-policy";
/// What the official GUI says about usernames (`usernameHint`).
pub const USERNAME_HINT: &str =
    "Usernames must be 2-16 characters, and can only contain letters, numbers, and underscores.";
/// The server's reason `invalid` (`service/signup.go`).
const USERNAME_INVALID: &str =
    "Usernames must be 2-16 characters long, and can use letters, numbers, and underscores.";
/// The GUI's banner for a taken name.
pub const USERNAME_TAKEN: &str = "Sorry, this username is already taken.";

/// Status codes of `signup` (`keybase1.StatusCode`).
const SC_BAD_USERNAME: i64 = 243;
const SC_BAD_EMAIL: i64 = 472;
const SC_USERNAME_TAKEN: i64 = 701;
const SC_BAD_INVITATION: i64 = 707;
const SC_USERNAME_RESERVED: i64 = 710;
const SC_TEAM_NAME: i64 = 711;
const SC_USERNAME_DELETED: i64 = 3221;
/// `user/lookup`: no such user.
const SC_NOT_FOUND: i64 = 205;
/// `libkb.ClientTriplesecVersion`.
const PWH_VERSION: &str = "3";
/// `randomPassphraseLen`.
const RANDOM_PASSWORD_BYTES: usize = 16;
/// Paper keys: `PaperKeySecretEntropy + PaperKeyIDBits + PaperKeyVersionBits` = 143 bits,
/// i.e. 13 words of 11 bits, the last one of version `PaperKeyVersion` (0).
pub const PAPER_KEY_WORDS: usize = 13;

fn err(m: impl std::fmt::Display) -> Error {
    Error::Login(m.to_string())
}

/// `GetPlatformString` (`runtime.GOOS`).
fn platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        os => os,
    }
}

/// Check a username as the official client does before asking the server: the GUI's
/// `isValidUsername` messages, then `kbun.CheckUsername` (2–16 characters,
/// `^(?:[a-zA-Z0-9]+_?)+$`).
pub fn check_username(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(err("Cannot be blank"));
    }
    if name.contains(char::is_whitespace) {
        return Err(err("No spaces allowed"));
    }
    if name.contains('.') {
        return Err(err("Usernames can't contain periods."));
    }
    if name.starts_with('_') {
        return Err(err("Usernames can't start with an underscore."));
    }
    if name.contains("__") {
        return Err(err(
            "Usernames can't contain double underscores to avoid confusion.",
        ));
    }
    let ok = (2..=16).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !ok {
        return Err(err(USERNAME_HINT));
    }
    Ok(())
}

/// What `user/username_available` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    /// Another account has it (the GUI offers to log in instead).
    Taken,
    /// Not available, with the official explanation.
    Unavailable(String),
}

/// `signup.checkUsernameAvailable`: `GET user/username_available` (no session).
pub async fn availability(api: &Api, name: &str) -> Result<Availability> {
    check_username(name)?;
    let r = api
        .get_json(
            "user/username_available",
            &[("username", name)],
            Auth::None,
            &[SC_OK],
        )
        .await?;
    if r["available"].as_bool() == Some(true) {
        return Ok(Availability::Available);
    }
    Ok(match r["reason"].as_str().unwrap_or_default() {
        "user" => Availability::Taken,
        reason => Availability::Unavailable(reason_text(reason).into()),
    })
}

fn reason_text(reason: &str) -> &'static str {
    match reason {
        "invalid" => USERNAME_INVALID,
        "reserved" => {
            "This username is reserved by the Keybase team, possibly for your organization. Contact reservations@keybase.io to claim it."
        }
        "user_deleted" => "This username has been deleted! Please pick another one.",
        "team" => "This username is already taken. Please pick another one.",
        _ => "This username is not available.",
    }
}

/// `GetInvitationCode` and `CheckInvitationCode`: the invitation the server hands out to
/// every client (`invitation_bypass_request`), checked as the GUI does.
pub async fn invitation(api: &Api) -> Result<String> {
    let r = api
        .get_json("invitation_bypass_request", &[], Auth::None, &[SC_OK])
        .await
        .map_err(|e| err(format!("Keybase gave no invitation for a new account ({e})")))?;
    let id = r["invitation_id"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or_else(|| err("Keybase gave no invitation for a new account"))?
        .to_string();
    api.get_json(
        "invitation/check",
        &[("invitation_id", id.as_str())],
        Auth::None,
        &[SC_OK],
    )
    .await?;
    Ok(id)
}

/// A new account's random password, stretched (the password itself is dropped).
pub struct NewPassword {
    pub salt: [u8; 16],
    pub stream: Zeroizing<[u8; STREAM_LEN]>,
}

/// `genPassphraseStream(randomPW)`: `base64(16 random bytes)` with a random 16-byte salt,
/// stretched (scrypt; blocking).
pub fn random_password() -> Result<NewPassword> {
    let raw = Zeroizing::new(random_bytes::<RANDOM_PASSWORD_BYTES>());
    let pw = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw.as_ref()));
    let salt = random_bytes::<16>();
    let stream = passphrase::stretch(&pw, &salt)?;
    Ok(NewPassword { salt, stream })
}

/// What `POST signup` gave back.
pub struct Joined {
    pub uid: String,
    pub token: Zeroizing<String>,
    pub csrf: Zeroizing<String>,
    pub ppgen: i64,
}

/// A `signup` the server refused ([`crate::provision::is_rejection`]), in the official words;
/// other errors as they are.
pub fn refusal(e: Error) -> Error {
    match &e {
        Error::Api { status, .. } if status.is_rejection() => join_error(status.code, &status.desc),
        _ => e,
    }
}

fn join_error(code: i64, desc: &str) -> Error {
    err(match code {
        SC_USERNAME_TAKEN => USERNAME_TAKEN.to_string(),
        SC_USERNAME_RESERVED => reason_text("reserved").into(),
        SC_USERNAME_DELETED => reason_text("user_deleted").into(),
        SC_TEAM_NAME => reason_text("team").into(),
        SC_BAD_USERNAME => USERNAME_INVALID.into(),
        SC_BAD_INVITATION => "Keybase refused the invitation for a new account; try again later.".into(),
        SC_BAD_EMAIL => "This email address is not valid.".into(),
        _ if !desc.is_empty() => format!("Keybase refused to create the account: {desc}"),
        _ => format!("Keybase refused to create the account (status {code})"),
    })
}

/// `SignupJoinEngine.Post`: create the account with a random password (`POST signup`, no
/// session), as the official desktop GUI asks (`skip_mail`, `verify_email`; no email unless
/// `email` is given). The server's uid must be the username's.
pub async fn join(
    api: &Api,
    username: &str,
    email: Option<&str>,
    invitation: &str,
    salt: &[u8; 16],
    stream: &[u8; STREAM_LEN],
) -> Result<Joined> {
    let (salt, pwh) = (hex::encode(salt), zeroize::Zeroizing::new(hex::encode(passphrase::pwh(stream))));
    let pdpka5 = passphrase::pdpka5_kid(stream)?.to_hex();
    let mut args = vec![
        ("salt", salt.as_str()),
        ("pwh", pwh.as_str()),
        ("random_pw", "1"),
        ("username", username),
        ("invitation_id", invitation),
        ("pwh_version", PWH_VERSION),
        ("skip_mail", "1"),
        ("pdpka5_kid", pdpka5.as_str()),
        ("platform", platform()),
        ("verify_email", "1"),
    ];
    match email {
        Some(e) => args.push(("email", e)),
        None => args.push(("no_email", "1")),
    }
    let r = api.post_form("signup", &args, Auth::None, &[SC_OK]).await?;
    let uid = r["uid"].as_str().unwrap_or_default().to_string();
    if uid != uid_from_username(username) {
        return Err(err("the server answered with another account's id"));
    }
    let text = |k: &str| {
        r[k].as_str()
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_string()))
            .ok_or_else(|| err("the server sent no session for the new account"))
    };
    let ppgen = r["me"]["basics"]["passphrase_generation"]
        .as_i64()
        .filter(|g| *g >= 1)
        .ok_or_else(|| err("the server sent no passphrase generation"))?;
    Ok(Joined {
        uid,
        token: text("session")?,
        csrf: text("csrf_token")?,
        ppgen,
    })
}

/// Whether the account `username` exists, and its password salt (`user/lookup`,
/// `basics.salt`): `None` if there is no such user.
pub async fn account_salt(api: &Api, username: &str) -> Result<Option<Vec<u8>>> {
    let r = api
        .get_json(
            "user/lookup",
            &[("username", username), ("fields", "basics")],
            Auth::None,
            &[SC_OK, SC_NOT_FOUND],
        )
        .await?;
    if r["status"]["code"].as_i64() == Some(SC_NOT_FOUND) {
        return Ok(None);
    }
    let them = &r["them"];
    let them = if them.is_array() { &them[0] } else { them };
    if them["id"].as_str() != Some(uid_from_username(username).as_str()) {
        return Err(err("the server answered with another account"));
    }
    them["basics"]["salt"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .map(Some)
        .ok_or_else(|| err("the server sent no password salt"))
}

/// The eldest device's `key/multi`, built and signed.
pub struct EldestPost {
    pub body: Json,
    /// The links at seqno 1 (eldest), 2 (subkey) and 3 (per-user key), by id.
    pub link_ids: [[u8; 32]; 3],
}

/// `DeviceKeygen.Push` for the eldest device (`DelegatorAggregator`): seqno 1 `eldest` (the
/// signing key signs itself; no `eldest_kid`, `prev: null`), seqno 2 `subkey`, seqno 3
/// `per_user_key` generation 1 (reverse-signed), and the per-user key seed boxed by our
/// encryption key for itself.
pub fn eldest_post(
    username: &str,
    dev: &NewDevice,
    puk: &PukKeys,
    root: &Root,
    ctime: i64,
) -> Result<EldestPost> {
    let user = User {
        uid: uid_from_username(username),
        username: username.to_string(),
        ..Default::default()
    };
    let (sig_kid, enc_kid) = (dev.keys.sig.kid(), dev.keys.dh.kid());
    let a = LinkArgs {
        user: &user,
        eldest: &sig_kid,
        root,
        ctime,
    };
    let mut l1 = a.link(
        "eldest",
        &sig_kid,
        1,
        &[0; 32],
        Json::Null,
        json!({"id": dev.id, "kid": sig_kid.to_hex(), "name": dev.name, "status": 1, "type": "desktop"}),
    );
    l1["prev"] = Json::Null;
    if let Some(b) = l1["body"].as_object_mut() {
        b.remove("eldest");
    }
    if let Some(k) = l1["body"]["key"].as_object_mut() {
        k.remove("eldest_kid");
    }
    let l1 = SignedLink::new(go_json(&l1)?, &dev.keys.sig, 1, "eldest", sig_kid.clone(), &sig_kid);
    let l2 = a.link(
        "subkey",
        &sig_kid,
        2,
        &l1.link_id,
        json!({"kid": enc_kid.to_hex(), "parent_kid": sig_kid.to_hex()}),
        json!({"id": dev.id, "kid": enc_kid.to_hex(), "status": 1}),
    );
    let l2 = SignedLink::new(go_json(&l2)?, &dev.keys.sig, 2, "subkey", enc_kid.clone(), &sig_kid);
    let l3 = a.link(
        "per_user_key",
        &sig_kid,
        3,
        &l2.link_id,
        provision::puk_section(1, puk),
        Json::Null,
    );
    let (item3, id3) = provision::sign_puk_link(l3, &dev.keys.sig, puk)?;
    let b = NaclEncryptionInfo::seal(puk.seed.as_ref(), &dev.keys.dh, &enc_kid)?;
    let body = json!({
        "sigs": [l1.arg(), l2.arg(), item3],
        "per_user_key": {
            "boxes": [{"box": b.to_armored(), "generation": 1, "receiver_kid": enc_kid.to_hex()}],
            "generation": 1,
        },
    });
    Ok(EldestPost {
        body,
        link_ids: [l1.link_id, l2.link_id, id3],
    })
}

/// `PostDeviceLKS`: the device's LKS server half and the LKS client half sealed to the device's
/// own encryption key from a throwaway key (`EncryptClientHalfRecovery`), with the passphrase
/// generation. `typ` is `desktop`, or `backup` for a paper key (whose server half is zeros).
pub async fn post_device_lks(
    api: &Api,
    device_id: &str,
    typ: &str,
    server_half: &[u8; 32],
    ppgen: i64,
    client_half: &[u8; 32],
    enc_kid: &Kid,
) -> Result<()> {
    let ctext = NaclEncryptionInfo::seal(client_half, &DhKey::generate(), enc_kid)?.to_armored();
    let (half, ppgen, kid) = (
        Zeroizing::new(hex::encode(server_half)),
        ppgen.to_string(),
        enc_kid.to_hex(),
    );
    api.post_form(
        "device/update",
        &[
            ("device_id", device_id),
            ("type", typ),
            ("lks_server_half", half.as_str()),
            ("ppgen", ppgen.as_str()),
            ("lks_client_half", ctext.as_str()),
            ("kid", kid.as_str()),
            ("platform", platform()),
        ],
        Auth::Required,
        &[SC_OK],
    )
    .await
    .map(drop)
}

/// The version of a paper-key word (`wordVersion`): the low 4 bits of its hash's last byte.
fn word_version(w: &str) -> u8 {
    sha256(w.as_bytes())[31] & 0x0f
}

/// `MakePaperKeyPhrase(PaperKeyVersion)`: 13 uniformly random words of the official list,
/// drawn again until the last one is of version 0.
pub fn paper_phrase() -> Zeroizing<String> {
    loop {
        let mut p = Zeroizing::new(String::with_capacity(PAPER_KEY_WORDS * 9));
        let mut last = "";
        for i in 0..PAPER_KEY_WORDS {
            if i > 0 {
                p.push(' ');
            }
            last = crate::kex2::random_word();
            p.push_str(last);
        }
        if word_version(last) == 0 {
            return p;
        }
    }
}

/// The paper device's name: the phrase's first two words (`PaperKeyPhrase.Prefix`).
pub fn paper_name(phrase: &str) -> String {
    phrase.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

/// A paper key about to be added: its phrase, keys and device.
pub struct NewPaperKey {
    pub phrase: Zeroizing<String>,
    pub device: NewDevice,
}

impl NewPaperKey {
    /// Make a phrase whose name does not collide with any device of `user`, and derive its
    /// keys (scrypt; blocking).
    pub fn generate(user: &User) -> Result<NewPaperKey> {
        loop {
            let phrase = paper_phrase();
            let name = paper_name(&phrase);
            if provision::name_in_use(user, &name).is_some() {
                continue;
            }
            let keys: DeviceKeys = crate::crypto::derive_paper_keys(&phrase)?;
            return Ok(NewPaperKey {
                device: NewDevice {
                    id: provision::new_device_id(),
                    name,
                    keys,
                },
                phrase,
            });
        }
    }
}

/// `PaperKeyGen.push`'s `key/multi`: the paper sibkey signed by our device `ours` (with the
/// paper key's reverse signature), its subkey, and our latest per-user key seed boxed by our
/// encryption key for the paper encryption key. `user` and `puks` are our freshly loaded,
/// Merkle-anchored self.
pub fn paper_post(
    user: &User,
    puks: &crate::puk::PukRing,
    ours: &DeviceKeys,
    paper: &NewDevice,
    root: &Root,
    ctime: i64,
) -> Result<([SignedLink; 2], Json)> {
    if user.keys.contains_key(&paper.keys.sig.kid()) || user.devices.contains_key(&paper.id) {
        return Err(err("this paper key is already on the sigchain"));
    }
    let links = provision::delegation_links_typed(user, ours, paper, "backup", root, ctime)?;
    let puk = provision::puk_box(user, puks, ours, paper)?;
    let body = provision::key_multi_body(&links, puk);
    Ok((links, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn usernames() {
        for ok in ["ab", "rkbtest_1a2b", "a_b_c", "abc_", "A1", &"x".repeat(16)] {
            assert!(check_username(ok).is_ok(), "{ok}");
        }
        let msg = |s: &str| check_username(s).unwrap_err().to_string();
        assert!(msg("").contains("blank"));
        assert!(msg("a b").contains("spaces"));
        assert!(msg("a.b").contains("periods"));
        assert!(msg("_ab").contains("start with an underscore"));
        assert!(msg("a__b").contains("double underscores"));
        for bad in ["a", &"x".repeat(17), "ab-c", "é1", "ab!"] {
            assert!(msg(bad).contains("2-16 characters"), "{bad}");
        }
    }

    /// Paper phrases have 13 list words, version 0, a two-word name, and derive the same keys
    /// however they are typed (as `NewPaperKeyPhrase` normalizes).
    #[test]
    fn paper_phrases() {
        let list: HashSet<&str> = crate::kex2::words().iter().copied().collect();
        let mut firsts = HashSet::new();
        for _ in 0..20 {
            let p = paper_phrase();
            let w: Vec<&str> = p.split(' ').collect();
            assert_eq!(w.len(), PAPER_KEY_WORDS);
            assert!(w.iter().all(|x| list.contains(x)));
            assert_eq!(word_version(w[12]), 0);
            firsts.insert(w[0].to_string());
        }
        assert!(firsts.len() > 10, "words are not random");
        let p = paper_phrase();
        assert_eq!(paper_name(&p).split(' ').count(), 2);
        let a = crate::crypto::derive_paper_keys(&p).unwrap();
        let b = crate::crypto::derive_paper_keys(&format!(" {} ", p.to_uppercase().replace(' ', "  "))).unwrap();
        assert_eq!(a.sig.kid(), b.sig.kid());
        assert_eq!(a.dh.kid(), b.dh.kid());
        // Version check as `NewPaperKeyPhraseCheckVersion` (the official word versions).
        assert_eq!(word_version("visit"), sha256(b"visit")[31] & 0x0f);
    }

    fn raw(payload: &str, sig_armored: &str) -> Json {
        let sig = crate::crypto::NaclSigInfo::from_armored(sig_armored).unwrap();
        json!({
            "seqno": serde_json::from_str::<Json>(payload).unwrap()["seqno"],
            "sig_version": 1,
            "payload_json": payload,
            "si1": crate::crypto::b64_encode(&sig.sig),
        })
    }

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

    /// The eldest post replays through our verifier: the device is active, the per-user key
    /// is generation 1, the box opens to the seed; then a paper key added by that device.
    #[test]
    fn eldest_and_paper_links_verify() {
        let dev = NewDevice::generate("Linux Device");
        let seed = [9u8; 32];
        let puk = PukKeys::from_seed(&seed);
        let p = eldest_post("rkbtest_x", &dev, &puk, &root(), 1_800_000_100).unwrap();
        let sigs = p.body["sigs"].as_array().unwrap();
        assert_eq!(sigs.len(), 3);
        assert_eq!(sigs[0]["type"], "eldest");
        assert_eq!(sigs[0]["is_primary"], "1");
        assert_eq!(sigs[0]["new_eldest"], "1");
        assert!(sigs[0].get("eldest_kid").is_none());
        assert_eq!(sigs[1]["eldest_kid"], dev.keys.sig.kid().to_hex());
        assert_eq!(sigs[2]["type"], "per_user_key");
        let payloads: Vec<String> = sigs
            .iter()
            .map(|s| {
                let i = crate::crypto::NaclSigInfo::from_armored(s["sig"].as_str().unwrap()).unwrap();
                String::from_utf8(i.verify().unwrap().to_vec()).unwrap()
            })
            .collect();
        // Layout of the official eldest link.
        let e: Json = serde_json::from_str(&payloads[0]).unwrap();
        assert_eq!(e["prev"], Json::Null);
        assert!(e["body"]["key"].get("eldest_kid").is_none());
        assert!(e["body"].get("eldest").is_none());
        assert_eq!(e["body"]["device"]["type"], "desktop");
        assert_eq!(e["body"]["device"]["name"], "Linux Device");
        for (i, pl) in payloads.iter().enumerate() {
            assert_eq!(sha256(pl.as_bytes()), p.link_ids[i]);
        }
        let links: Vec<Json> = payloads
            .iter()
            .zip(sigs)
            .map(|(pl, s)| raw(pl, s["sig"].as_str().unwrap()))
            .collect();
        let uid = uid_from_username("rkbtest_x");
        let bundles: HashSet<Kid> = [dev.keys.sig.kid(), dev.keys.dh.kid()].into();
        let u = crate::user::verify_chain(&uid, "rkbtest_x", &links, &bundles, None).unwrap();
        assert!(provision::device_is_active(&u, &dev.id, &dev.keys));
        assert_eq!(u.eldest, Some(dev.keys.sig.kid()));
        let latest = u.latest_puk().unwrap();
        assert_eq!(latest.generation, 1);
        assert_eq!(latest.sig_kid, puk.sig.kid());
        let b = &p.body["per_user_key"]["boxes"][0];
        assert_eq!(b["receiver_kid"], dev.keys.dh.kid().to_hex());
        let opened = NaclEncryptionInfo::from_armored(b["box"].as_str().unwrap())
            .unwrap()
            .open(&dev.keys.dh)
            .unwrap();
        assert_eq!(opened.as_slice(), seed.as_slice());

        // A paper key added by the new device: a backup sibkey named by its first two words.
        let paper = NewPaperKey::generate(&u).unwrap();
        let ring = crate::puk::PukRing { keys: [(1, puk.clone())].into() };
        let (pl, body) = paper_post(&u, &ring, &dev.keys, &paper.device, &root(), 1_800_000_200).unwrap();
        assert_eq!(pl[0].seqno, 4);
        let mut all = links.clone();
        all.push(raw(&pl[0].payload, &pl[0].sig.to_armored()));
        all.push(raw(&pl[1].payload, &pl[1].sig.to_armored()));
        let bundles: HashSet<Kid> = [
            dev.keys.sig.kid(),
            dev.keys.dh.kid(),
            paper.device.keys.sig.kid(),
            paper.device.keys.dh.kid(),
        ]
        .into();
        let u2 = crate::user::verify_chain(&uid, "rkbtest_x", &all, &bundles, None).unwrap();
        assert!(provision::device_is_active(&u2, &paper.device.id, &paper.device.keys));
        assert_eq!(u2.devices[&paper.device.id].typ, "backup");
        assert_eq!(u2.devices[&paper.device.id].name, paper_name(&paper.phrase));
        let pb = &body["per_user_key"]["boxes"][0];
        assert_eq!(pb["receiver_kid"], paper.device.keys.dh.kid().to_hex());
        // The paper key derived from the phrase opens the box.
        let k = crate::crypto::derive_paper_keys(&paper.phrase).unwrap();
        let opened = NaclEncryptionInfo::from_armored(pb["box"].as_str().unwrap())
            .unwrap()
            .open(&k.dh)
            .unwrap();
        assert_eq!(opened.as_slice(), seed.as_slice());
    }
}
