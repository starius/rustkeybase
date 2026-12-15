//! Keybase crypto primitives: KIDs, Ed25519 signing keys, NaCl DH keys, box/secretbox, paper-key
//! derivation, HMAC derivations, keybase packets and `NaclSigInfo`.
//! See docs/protocol/auth-keys.md §2, §5.3, §6.

use crate::error::{Result, crypto_err, decode_err};
use crate::msgpack::{self, Value, bin, map};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use crypto_secretbox::aead::{Aead, KeyInit};
use ed25519_dalek::{Signer, Verifier};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

pub const KID_TYPE_ED25519: u8 = 0x20;
pub const KID_TYPE_DH: u8 = 0x21;
pub const TAG_SIGNATURE: u16 = 514;
pub const TAG_ENCRYPTION: u16 = 515;

pub const PREFIX_NIST: &str = "Keybase-Auth-NIST-1";
/// Signature prefixes accepted in v2 `NaclSigInfo`s (`kbcrypto/signature_prefix.go`).
const PREFIX_WHITELIST: &[&str] = &[
    "Keybase-KBFS-1",
    "Keybase-Sigchain-1",
    "Keybase-Chat-Attachment-1",
    PREFIX_NIST,
    "Keybase-Chat-1",
    "Keybase-Chat-2",
    "Keybase-Sigchain-3",
    "Keybase-TeamStore-1",
];

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS RNG failed");
    b
}

/// Copy a 32-byte secret into zeroizing storage.
pub fn secret32(b: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    (b.len() == 32).then(|| {
        out.copy_from_slice(b);
        out
    })
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

// ---------------------------------------------------------------------------------------------
// KIDs

/// A key id: binary `0x01 || type || key || 0x0a` for NaCl keys; PGP KIDs have other shapes.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Kid(Vec<u8>);

impl Kid {
    pub fn nacl(typ: u8, public: &[u8; 32]) -> Kid {
        let mut v = Vec::with_capacity(35);
        v.extend_from_slice(&[0x01, typ]);
        v.extend_from_slice(public);
        v.push(0x0a);
        Kid(v)
    }
    pub fn from_hex(s: &str) -> Result<Kid> {
        let b = hex::decode(s).map_err(|e| decode_err(format!("bad KID hex {s:?}: {e}")))?;
        Kid::from_bytes(b)
    }
    pub fn from_bytes(b: Vec<u8>) -> Result<Kid> {
        if b.len() < 3 || b[0] != 0x01 || b[b.len() - 1] != 0x0a {
            return Err(decode_err("malformed KID"));
        }
        Ok(Kid(b))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
    pub fn key_type(&self) -> u8 {
        self.0[1]
    }
    /// The raw 32-byte public key if this is a NaCl KID of the given type.
    pub fn nacl_public(&self, typ: u8) -> Option<[u8; 32]> {
        (self.0.len() == 35 && self.0[1] == typ).then(|| self.0[2..34].try_into().unwrap())
    }
    pub fn is_nacl(&self) -> bool {
        self.nacl_public(KID_TYPE_ED25519).is_some() || self.nacl_public(KID_TYPE_DH).is_some()
    }
    /// Verify an Ed25519 signature made by this KID (no prefix).
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<()> {
        let pk = self
            .nacl_public(KID_TYPE_ED25519)
            .ok_or_else(|| crypto_err("not an Ed25519 KID"))?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(crypto_err)?;
        vk.verify(msg, &ed25519_dalek::Signature::from_bytes(sig))
            .map_err(|_| crypto_err(format!("bad signature by {self}")))
    }
}

impl fmt::Display for Kid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}
impl fmt::Debug for Kid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Kid({self})")
    }
}

// ---------------------------------------------------------------------------------------------
// Keys

/// Ed25519 signing key (zeroized on drop by ed25519-dalek).
#[derive(Clone)]
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        SigningKey(ed25519_dalek::SigningKey::from_bytes(seed))
    }
    /// A fresh random key (`GenerateNaclSigningKeyPair`).
    pub fn generate() -> Self {
        Self::from_seed(&Zeroizing::new(random_bytes::<32>()))
    }
    /// The 32-byte seed (the secret to store).
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    pub fn kid(&self) -> Kid {
        Kid::nacl(KID_TYPE_ED25519, &self.public())
    }
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
    /// Sign `prefix || 0x00 || msg` (`SignInfoV2`).
    pub fn sign_prefixed(&self, prefix: &str, msg: &[u8]) -> [u8; 64] {
        self.sign(&prefixed(prefix, msg))
    }
    /// A version-0 attached `NaclSigInfo` over `msg`.
    pub fn sign_info_v0(&self, msg: &[u8]) -> NaclSigInfo {
        NaclSigInfo::new(self.kid(), msg.to_vec(), self.sign(msg), 0, None)
    }
    pub fn sign_info_v2(&self, prefix: &str, msg: &[u8]) -> NaclSigInfo {
        let sig = self.sign_prefixed(prefix, msg);
        NaclSigInfo::new(self.kid(), msg.to_vec(), sig, 2, Some(prefix.to_string()))
    }
}

fn prefixed(prefix: &str, msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(prefix.len() + 1 + msg.len());
    v.extend_from_slice(prefix.as_bytes());
    v.push(0);
    v.extend_from_slice(msg);
    v
}

/// Curve25519 (NaCl box) key pair. The secret is used raw, as Go's `box.GenerateKey` does.
/// x25519-dalek's `StaticSecret` wipes its bytes on drop.
#[derive(Clone)]
pub struct DhKey(x25519_dalek::StaticSecret);

impl DhKey {
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        DhKey(x25519_dalek::StaticSecret::from(*secret))
    }
    /// A fresh random key (`GenerateNaclDHKeyPair`: 32 random bytes, used raw).
    pub fn generate() -> Self {
        Self::from_secret(&Zeroizing::new(random_bytes::<32>()))
    }
    /// The raw 32-byte secret (the secret to store).
    pub fn secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }
    pub fn public(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&self.0).to_bytes()
    }
    pub fn kid(&self) -> Kid {
        Kid::nacl(KID_TYPE_DH, &self.public())
    }
    /// `crypto_box_beforenm`: HSalsa20(key = X25519(secret, other), input = 0^16).
    fn box_key(&self, other: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let shared = self
            .0
            .diffie_hellman(&x25519_dalek::PublicKey::from(*other));
        let mut k = salsa20::hsalsa::<salsa20::cipher::consts::U10>(
            shared.as_bytes().into(),
            &Default::default(),
        );
        let out = Zeroizing::new(<[u8; 32]>::from(k));
        k.as_mut_slice().zeroize();
        out
    }
    /// NaCl `box.Open`: ciphertext is `tag(16) || data`.
    pub fn box_open(
        &self,
        sender: &[u8; 32],
        nonce: &[u8; 24],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        secretbox_open(&self.box_key(sender), nonce, ct).map_err(|_| crypto_err("box open failed"))
    }
    pub fn box_seal(&self, recipient: &[u8; 32], nonce: &[u8; 24], msg: &[u8]) -> Vec<u8> {
        secretbox_seal(&self.box_key(recipient), nonce, msg)
    }
    /// The chat pairwise MAC between our key and `other` over `input` (`makeOnePairwiseMAC`):
    /// `HMAC-SHA256(DeriveFromSecret(box_beforenm(us, other), reason), input)`. Symmetric: the
    /// sender (its secret, our public) and we (our secret, its public) compute the same MAC.
    pub fn pairwise_mac(&self, other: &[u8; 32], input: &[u8]) -> [u8; 32] {
        let k = derive_from_secret(&self.box_key(other), PAIRWISE_MAC_REASON);
        *hmac256(&*k, input)
    }
}

/// `DeriveReasonChatPairwiseMAC`.
pub const PAIRWISE_MAC_REASON: &str = "Derived-Chat-Pairwise-HMAC-SHA256-1";

/// The constant key that signs chat headers authenticated by pairwise MACs instead (Ed25519 from
/// the all-zero seed, `dummySigningKey` in `chat/boxer.go`).
pub fn dummy_signing_key() -> SigningKey {
    SigningKey::from_seed(&[0; 32])
}

/// NaCl secretbox (XSalsa20-Poly1305), ciphertext is `tag(16) || data`.
pub fn secretbox_open(key: &[u8; 32], nonce: &[u8; 24], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crypto_secretbox::XSalsa20Poly1305::new(key.into())
        .decrypt(nonce.into(), ct)
        .map(Zeroizing::new)
        .map_err(|_| crypto_err("secretbox open failed"))
}

pub fn secretbox_seal(key: &[u8; 32], nonce: &[u8; 24], msg: &[u8]) -> Vec<u8> {
    crypto_secretbox::XSalsa20Poly1305::new(key.into())
        .encrypt(nonce.into(), msg)
        .expect("secretbox seal")
}

// ---------------------------------------------------------------------------------------------
// Derivations

fn hmac256(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac takes any key length");
    m.update(msg);
    Zeroizing::new(m.finalize().into_bytes().into())
}

/// `DeriveFromSecret`: HMAC-SHA256(key = secret, msg = reason). Used for PUK derivations.
pub fn derive_from_secret(secret: &[u8; 32], reason: &str) -> Zeroizing<[u8; 32]> {
    hmac256(secret, reason.as_bytes())
}

/// `DeriveSymmetricKey`: HMAC-SHA256(key = reason, msg = secret). Used for chat message keys.
pub fn derive_symmetric_key(secret: &[u8; 32], reason: &str) -> Zeroizing<[u8; 32]> {
    hmac256(reason.as_bytes(), secret)
}

/// The teambot key of `bot_uid` for a team application key (`deriveTeambotKeyFromAppKey`,
/// `teambot/member_keyer.go`): HMAC-SHA256(key = app key, msg = uid || app || reason). Messages
/// keyed for a restricted bot (`botUID` set) are encrypted with it instead of the app key.
pub fn teambot_key(app_key: &[u8; 32], bot_uid: &[u8], application: u8) -> Zeroizing<[u8; 32]> {
    let msg = [bot_uid, &[application], b"Keybase-Teambot-Key-1"].concat();
    hmac256(app_key, &msg)
}

/// Team derivation (`teams/keys.go`): HMAC-SHA512(key = seed, msg = ctx) truncated to 32 bytes.
pub fn team_derive(seed: &[u8; 32], ctx: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(seed).expect("hmac takes any key length");
    m.update(ctx);
    let full = Zeroizing::new(m.finalize().into_bytes());
    Zeroizing::new(full[..32].try_into().unwrap())
}

pub const PUK_REASON_SIG: &str = "Derived-User-NaCl-EdDSA-1";
pub const PUK_REASON_DH: &str = "Derived-User-NaCl-DH-1";
pub const PUK_REASON_PREV: &str = "Derived-User-NaCl-SecretBox-1";

/// The keys expanded from a per-user-key seed (auth-keys.md §5.3).
#[derive(Clone)]
pub struct PukKeys {
    pub seed: Zeroizing<[u8; 32]>,
    pub sig: SigningKey,
    pub dh: DhKey,
    /// Secretbox key that seals the previous generation's seed.
    pub prev_key: Zeroizing<[u8; 32]>,
}

impl PukKeys {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        PukKeys {
            seed: Zeroizing::new(*seed),
            sig: SigningKey::from_seed(&derive_from_secret(seed, PUK_REASON_SIG)),
            dh: DhKey::from_secret(&derive_from_secret(seed, PUK_REASON_DH)),
            prev_key: derive_from_secret(seed, PUK_REASON_PREV),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Paper keys

/// A device's key pair: the Ed25519 signing key (a sibkey) and the Curve25519 encryption key
/// (its subkey). Derived from the phrase for a paper key (auth-keys.md §2), random otherwise.
#[derive(Clone)]
pub struct DeviceKeys {
    pub sig: SigningKey,
    pub dh: DhKey,
}

impl DeviceKeys {
    pub fn generate() -> Self {
        DeviceKeys {
            sig: SigningKey::generate(),
            dh: DhKey::generate(),
        }
    }
}

/// Keys derived from a paper-key phrase.
pub type PaperKeys = DeviceKeys;

/// Trim, lowercase, collapse whitespace. Built in place so no unwiped copies of the phrase remain.
pub fn normalize_paper_phrase(phrase: &str) -> Zeroizing<String> {
    // Lowercasing grows a string by at most 1.5x, so this never reallocates (which would leave a copy).
    let mut out = Zeroizing::new(String::with_capacity(phrase.len() * 2));
    for w in phrase.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.extend(w.chars().flat_map(char::to_lowercase));
    }
    out
}

/// Derive the paper device keys: scrypt(N=2^15, r=8, p=1, 128 bytes, empty salt) of the normalized
/// phrase; Ed25519 seed = bytes 32..64, DH secret = bytes 64..96. CPU-heavy: call off the async runtime.
pub fn derive_paper_keys(phrase: &str) -> Result<PaperKeys> {
    let norm = normalize_paper_phrase(phrase);
    let words: Vec<&str> = norm.split(' ').collect();
    if words.len() < 13 {
        return Err(crypto_err(format!(
            "paper key has {} words, need 13",
            words.len()
        )));
    }
    if sha256(words.last().unwrap().as_bytes())[31] & 0x0f != 0 {
        return Err(crypto_err(
            "paper key has wrong version (typo in the last word?)",
        ));
    }
    let params = scrypt::Params::new(15, 8, 1, scrypt::Params::RECOMMENDED_LEN)
        .expect("valid scrypt params");
    let mut out = Zeroizing::new([0u8; 128]);
    scrypt::scrypt(norm.as_bytes(), &[], &params, out.as_mut()).map_err(crypto_err)?;
    let sig_seed: &[u8; 32] = out[32..64].try_into().unwrap();
    let dh_seed: &[u8; 32] = out[64..96].try_into().unwrap();
    Ok(PaperKeys {
        sig: SigningKey::from_seed(sig_seed),
        dh: DhKey::from_secret(dh_seed),
    })
}

// ---------------------------------------------------------------------------------------------
// Keybase packets (kbcrypto/kbpackets.go)

/// Encode `{body, hash?, tag, version: 1}`. With `with_hash`, the hash is sha256 of the packet encoded
/// with an empty hash value.
pub fn encode_packet(tag: u16, body: Value, with_hash: bool) -> Vec<u8> {
    let pkt = |hash: Option<Vec<u8>>| {
        let mut e = vec![
            ("body", body.clone()),
            ("tag", Value::from(tag)),
            ("version", Value::from(1)),
        ];
        if let Some(h) = hash {
            e.push(("hash", map([("type", Value::from(8)), ("value", bin(h))])));
        }
        msgpack::encode(&map(e))
    };
    if !with_hash {
        return pkt(None);
    }
    let h = sha256(&pkt(Some(Vec::new())));
    pkt(Some(h.to_vec()))
}

/// Decode a packet and return its body. Like Go's `DecodePacketFromBytes` the caller should
/// re-encode the typed body and compare (see [`decode_strict`]).
fn decode_packet(data: &[u8], tag: u16) -> Result<(Value, bool)> {
    let v = msgpack::decode(data)?;
    let got = msgpack::req(&v, "tag")?.as_u64();
    if got != Some(tag as u64) {
        return Err(decode_err(format!("packet tag {got:?}, want {tag}")));
    }
    let has_hash = !matches!(msgpack::get(&v, "hash"), None | Some(Value::Nil));
    Ok((msgpack::req(&v, "body")?.clone(), has_hash))
}

/// Decode a packet into `T` and require that re-encoding gives back the exact input bytes
/// (Go's "fishy msgpack" check). Since we recompute the hash on re-encode, this also checks the hash.
fn decode_strict<T>(
    data: &[u8],
    tag: u16,
    from: impl Fn(&Value) -> Result<T>,
    to: impl Fn(&T) -> Value,
) -> Result<T> {
    let (body, has_hash) = decode_packet(data, tag)?;
    let t = from(&body)?;
    if encode_packet(tag, to(&t), has_hash) != data {
        return Err(decode_err("non-canonical packet or bad packet hash"));
    }
    Ok(t)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    B64.decode(s.trim()).map_err(decode_err)
}
pub fn b64_encode(b: &[u8]) -> String {
    B64.encode(b)
}

// ---------------------------------------------------------------------------------------------
// NaclSigInfo (kbcrypto/nacl_sig_info.go)

#[derive(Clone, Debug, PartialEq)]
pub struct NaclSigInfo {
    pub kid: Kid,
    pub payload: Vec<u8>,
    pub sig: [u8; 64],
    pub sig_type: i64,
    pub hash_type: i64,
    pub detached: bool,
    pub version: i64,
    pub prefix: Option<String>,
}

impl NaclSigInfo {
    pub fn new(
        kid: Kid,
        payload: Vec<u8>,
        sig: [u8; 64],
        version: i64,
        prefix: Option<String>,
    ) -> Self {
        NaclSigInfo {
            kid,
            payload,
            sig,
            sig_type: 32,
            hash_type: 10,
            detached: true,
            version,
            prefix,
        }
    }

    fn to_value(&self) -> Value {
        let mut e = vec![
            ("key", bin(self.kid.as_bytes())),
            ("sig", bin(self.sig.to_vec())),
            ("sig_type", Value::from(self.sig_type)),
            ("hash_type", Value::from(self.hash_type)),
            ("detached", Value::from(self.detached)),
        ];
        if !self.payload.is_empty() {
            e.push(("payload", bin(self.payload.clone())));
        }
        if self.version != 0 {
            e.push(("version", Value::from(self.version)));
        }
        if let Some(p) = self.prefix.as_ref().filter(|p| !p.is_empty()) {
            e.push(("prefix", Value::from(p.as_str())));
        }
        map(e)
    }

    fn from_value(v: &Value) -> Result<Self> {
        let int = |k| {
            msgpack::get(v, k)
                .map(msgpack::as_i64)
                .transpose()
                .map(Option::unwrap_or_default)
        };
        Ok(NaclSigInfo {
            kid: Kid::from_bytes(msgpack::as_bytes(msgpack::req(v, "key")?)?)?,
            payload: msgpack::get(v, "payload")
                .map(msgpack::as_bytes)
                .transpose()?
                .unwrap_or_default(),
            sig: msgpack::as_array(msgpack::req(v, "sig")?)?,
            sig_type: int("sig_type")?,
            hash_type: int("hash_type")?,
            detached: msgpack::get(v, "detached")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            version: int("version")?,
            prefix: msgpack::get(v, "prefix")
                .and_then(Value::as_str)
                .map(str::to_string),
        })
    }

    /// The packet bytes with hash (what `EncodePacketToBytes` produces).
    pub fn to_packet(&self) -> Vec<u8> {
        encode_packet(TAG_SIGNATURE, self.to_value(), true)
    }
    pub fn to_armored(&self) -> String {
        b64_encode(&self.to_packet())
    }
    pub fn from_packet(data: &[u8]) -> Result<Self> {
        decode_strict(data, TAG_SIGNATURE, Self::from_value, Self::to_value)
    }
    pub fn from_armored(s: &str) -> Result<Self> {
        Self::from_packet(&b64_decode(s)?)
    }

    /// Verify the attached payload; returns it on success.
    pub fn verify(&self) -> Result<&[u8]> {
        if self.payload.is_empty() {
            return Err(crypto_err("empty signature payload"));
        }
        match self.version {
            0 | 1 => self.kid.verify(&self.payload, &self.sig)?,
            2 => {
                let p = self.prefix.as_deref().unwrap_or_default();
                if !PREFIX_WHITELIST.contains(&p) {
                    return Err(crypto_err(format!("signature prefix {p:?} not allowed")));
                }
                self.kid.verify(&prefixed(p, &self.payload), &self.sig)?
            }
            v => return Err(crypto_err(format!("unhandled signature version {v}"))),
        }
        Ok(&self.payload)
    }

    /// SigID base = sha256 of the packet bytes (`ComputeSigIDFromSigBody`).
    pub fn sig_id_base(&self, with_hash: bool) -> [u8; 32] {
        sha256(&self.to_packet_with(with_hash))
    }

    /// The packet bytes, with or without the hash field (pre-1.0.16 Go clients omitted it).
    pub fn to_packet_with(&self, with_hash: bool) -> Vec<u8> {
        encode_packet(TAG_SIGNATURE, self.to_value(), with_hash)
    }
}

// ---------------------------------------------------------------------------------------------
// NaclEncryptionInfo (libkb/naclwrap.go): a box packet, used for PUK boxes.

#[derive(Clone, Debug)]
pub struct NaclEncryptionInfo {
    pub ciphertext: Vec<u8>,
    pub enc_type: i64,
    pub nonce: [u8; 24],
    pub receiver: Kid,
    pub sender: Kid,
}

impl NaclEncryptionInfo {
    fn to_value(&self) -> Value {
        map([
            ("ciphertext", bin(self.ciphertext.clone())),
            ("enc_type", Value::from(self.enc_type)),
            ("nonce", bin(self.nonce.to_vec())),
            ("receiver_key", bin(self.receiver.as_bytes())),
            ("sender_key", bin(self.sender.as_bytes())),
        ])
    }
    fn from_value(v: &Value) -> Result<Self> {
        Ok(NaclEncryptionInfo {
            ciphertext: msgpack::as_bytes(msgpack::req(v, "ciphertext")?)?,
            enc_type: msgpack::as_i64(msgpack::req(v, "enc_type")?)?,
            nonce: msgpack::as_array(msgpack::req(v, "nonce")?)?,
            receiver: Kid::from_bytes(msgpack::as_bytes(msgpack::req(v, "receiver_key")?)?)?,
            sender: Kid::from_bytes(msgpack::as_bytes(msgpack::req(v, "sender_key")?)?)?,
        })
    }
    pub fn from_armored(s: &str) -> Result<Self> {
        decode_strict(
            &b64_decode(s)?,
            TAG_ENCRYPTION,
            Self::from_value,
            Self::to_value,
        )
    }
    pub fn to_armored(&self) -> String {
        b64_encode(&encode_packet(TAG_ENCRYPTION, self.to_value(), true))
    }

    /// Seal `msg` from `sender` to the DH public key in `receiver`.
    pub fn seal(msg: &[u8], sender: &DhKey, receiver: &Kid) -> Result<Self> {
        let rpub = receiver
            .nacl_public(KID_TYPE_DH)
            .ok_or_else(|| crypto_err("receiver is not a DH KID"))?;
        let nonce = random_bytes::<24>();
        Ok(NaclEncryptionInfo {
            ciphertext: sender.box_seal(&rpub, &nonce, msg),
            enc_type: KID_TYPE_DH as i64,
            nonce,
            receiver: receiver.clone(),
            sender: sender.kid(),
        })
    }

    /// Open with our key (`NaclDHKeyPair.Decrypt`): checks type and receiver; returns plaintext.
    pub fn open(&self, ours: &DhKey) -> Result<Zeroizing<Vec<u8>>> {
        if self.enc_type != KID_TYPE_DH as i64 {
            return Err(crypto_err("bad encryption type"));
        }
        if self.receiver != ours.kid() {
            return Err(crypto_err("box is for another receiver"));
        }
        let spub = self
            .sender
            .nacl_public(KID_TYPE_DH)
            .ok_or_else(|| crypto_err("sender is not a DH key"))?;
        ours.box_open(&spub, &self.nonce, &self.ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors generated by a Go program against the upstream kbcrypto package, golang.org/x/crypto
    // nacl/box, nacl/secretbox and scrypt (see the M1 commit message).
    const PHRASE: &str =
        "fiction stomach horror rather gown satisfy liberty tackle obvious couch absurd bike agree";
    const PAPER_SIG_KID: &str =
        "01205311b5be31de053ff0ecd0d296f752176083d6cc95eb56b0704c5aafac9e49440a";
    const PAPER_ENC_KID: &str =
        "012176c28000c21edf5970b019dbc4f83c132e9f5e5f562c81c732776be322e5a83b0a";
    const SIG_V0: &str = "84a4626f647986a86465746163686564c3a9686173685f747970650aa36b6579c42301205311b5be31de053ff0ecd0d296f752176083d6cc95eb56b0704c5aafac9e49440aa77061796c6f6164c4117b2268656c6c6f223a22776f726c64227da3736967c440d16818c3279b2be12e73a891e17b13e079624327975ebf7d89913a1c8360406a78ba5163bb3c37ccd690cbfd9d4904621923a3eb06f895355f4f5ee94daafe04a87369675f7479706520a46861736882a47479706508a576616c7565c4208437bfa0af503a176afc15d8414fce74413448a351bba81f72aef9cd5cf1ad21a3746167cd0202a776657273696f6e01";
    const SIG_V2: &str = "84a4626f647988a86465746163686564c3a9686173685f747970650aa36b6579c42301205311b5be31de053ff0ecd0d296f752176083d6cc95eb56b0704c5aafac9e49440aa77061796c6f6164c4077061796c6f6164a6707265666978b34b6579626173652d417574682d4e4953542d31a3736967c44057140792822969baed857e7a17125217c899b6708b9390951cd3f403d426c30d812661e669997531fb3193e3c0126ab8a6c2c17b50be78b2ae8b7460ccfc4a07a87369675f7479706520a776657273696f6e02a46861736882a47479706508a576616c7565c420fc77df9ba6729961d3a0ee952552aa56e55fb51c39d84c2de7cc4c9c382da2b2a3746167cd0202a776657273696f6e01";
    const BOX: &str = "84a4626f647985aa63697068657274657874c430435bc0734bebde136ef8fcb7f3886f0c66f121898a2164d2d6e1a0061e902d5fdec7408b8828fe08ff37fdd6dd387891a8656e635f7479706521a56e6f6e6365c4186465666768696a6b6c6d6e6f707172737475767778797a7bac72656365697665725f6b6579c42301218f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f0aaa73656e6465725f6b6579c423012176c28000c21edf5970b019dbc4f83c132e9f5e5f562c81c732776be322e5a83b0aa46861736882a47479706508a576616c7565c42040d5beb92f9fcc26717282729e2fbf7435d96b5c7ee53b58328b3750389c9579a3746167cd0203a776657273696f6e01";
    const PUK_SIG_KID: &str =
        "0120be23689870a844205d99a8523067f1a7dac1756c0b9c27dcd9f9d11d03daf0660a";
    const PUK_ENC_KID: &str =
        "0121c9971b971aa99f9db58da1fd5bf8d45eee6c51746d89189b1f74edc9e482833e0a";
    const PUK_PREV_KEY: &str = "e0fd4c9061103c1a465d3bbe46373c849bcd18e97ae9eb738389fd7758df3fb7";
    const PUK_PREV: &str = "9301c4186465666768696a6b6c6d6e6f707172737475767778797a7bc430bcda1d8185796ce42f7f07eeae015a52da73acc54da78f087d40483761cecdcb973a337e3c2469355e88670ec184b429";

    fn paper() -> PaperKeys {
        derive_paper_keys(&format!(
            "  {}  ",
            PHRASE.to_uppercase().replace(' ', "\t ")
        ))
        .unwrap()
    }

    #[test]
    fn paper_key_derivation() {
        let k = paper();
        assert_eq!(k.sig.kid().to_hex(), PAPER_SIG_KID);
        assert_eq!(k.dh.kid().to_hex(), PAPER_ENC_KID);
        assert!(derive_paper_keys("fiction stomach horror").is_err());
        // wrong last word: version nibble check
        assert!(derive_paper_keys(&PHRASE.replace("agree", "shy")).is_err());
    }

    #[test]
    fn sig_info_packets_match_go() {
        let k = paper();
        let s0 = k.sig.sign_info_v0(br#"{"hello":"world"}"#);
        assert_eq!(hex::encode(s0.to_packet()), SIG_V0);
        let s2 = k.sig.sign_info_v2(PREFIX_NIST, b"payload");
        assert_eq!(hex::encode(s2.to_packet()), SIG_V2);

        let d = NaclSigInfo::from_packet(&hex::decode(SIG_V2).unwrap()).unwrap();
        assert_eq!(d, s2);
        assert_eq!(d.verify().unwrap(), b"payload");
        let d0 = NaclSigInfo::from_armored(&b64_encode(&hex::decode(SIG_V0).unwrap())).unwrap();
        assert_eq!(d0.verify().unwrap(), br#"{"hello":"world"}"#);

        let mut bad = d0.clone();
        bad.payload[2] ^= 1;
        assert!(bad.verify().is_err());
        let mut bad = d.clone();
        bad.prefix = Some("Keybase-Bogus-1".into());
        assert!(bad.verify().is_err());
        // a flipped byte breaks the packet hash
        let mut raw = hex::decode(SIG_V0).unwrap();
        let n = raw.len();
        raw[n - 20] ^= 1;
        assert!(NaclSigInfo::from_packet(&raw).is_err());
    }

    #[test]
    fn box_packet_matches_go() {
        let k = paper();
        let mut rsec = [0u8; 32];
        rsec.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
        let receiver = DhKey::from_secret(&rsec);
        let nei =
            NaclEncryptionInfo::from_armored(&b64_encode(&hex::decode(BOX).unwrap())).unwrap();
        assert_eq!(nei.sender, k.dh.kid());
        assert_eq!(nei.open(&receiver).unwrap().as_slice(), &[0x42; 32]);
        assert!(nei.open(&k.dh).is_err());
        // our seal with the same nonce gives the same ciphertext
        assert_eq!(
            k.dh.box_seal(&receiver.public(), &nei.nonce, &[0x42; 32]),
            nei.ciphertext
        );
        let ours = NaclEncryptionInfo::seal(b"hi", &k.dh, &receiver.kid()).unwrap();
        let back = NaclEncryptionInfo::from_armored(&ours.to_armored()).unwrap();
        assert_eq!(back.open(&receiver).unwrap().as_slice(), b"hi");
    }

    #[test]
    fn puk_derivation_and_prev_secretbox() {
        let p = PukKeys::from_seed(&[0x42; 32]);
        assert_eq!(p.sig.kid().to_hex(), PUK_SIG_KID);
        assert_eq!(p.dh.kid().to_hex(), PUK_ENC_KID);
        assert_eq!(hex::encode(*p.prev_key), PUK_PREV_KEY);
        let v = msgpack::decode(&hex::decode(PUK_PREV).unwrap()).unwrap();
        let a = v.as_array().unwrap();
        let nonce: [u8; 24] = msgpack::as_array(&a[1]).unwrap();
        let sealed = msgpack::as_bytes(&a[2]).unwrap();
        assert_eq!(
            secretbox_open(&p.prev_key, &nonce, &sealed)
                .unwrap()
                .as_slice(),
            &[0x41; 32]
        );
        assert_eq!(secretbox_seal(&p.prev_key, &nonce, &[0x41; 32]), sealed);
        assert!(secretbox_open(&[0; 32], &nonce, &sealed).is_err());
    }

    #[test]
    fn hmac_helpers() {
        // RFC 4231 test case 2: HMAC zero-pads short keys, so "Jefe" padded to 32 bytes is the same key.
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        let msg = "what do ya want for nothing?";
        assert_eq!(
            hex::encode(*team_derive(&key, msg.as_bytes())),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
        );
        assert_eq!(
            hex::encode(*derive_from_secret(&key, msg)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_ne!(
            *derive_symmetric_key(&key, msg),
            *derive_from_secret(&key, msg)
        );
    }

    #[test]
    fn kid_parsing() {
        let k = Kid::from_hex(PAPER_SIG_KID).unwrap();
        assert!(k.nacl_public(KID_TYPE_ED25519).is_some() && k.nacl_public(KID_TYPE_DH).is_none());
        assert!(Kid::from_hex("0220aa0a").is_err());
    }
}
