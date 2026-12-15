//! Ephemeral (exploding-message) keys: device, user and team EKs, as `go/ephemeral` does
//! (docs/protocol/ephemeral.md). Device EK seeds and our user/team EK boxes live in the vault
//! ([`EkVault`]); everything is deleted on Go's schedule ([`Ek::cleanup`]).

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{
    DeviceKeys, DhKey, Kid, NaclEncryptionInfo, NaclSigInfo, SigningKey, derive_from_secret,
    random_bytes, secret32,
};
use crate::error::{Error, Result};
use crate::merkle::{Merkle, Root};
use crate::puk::PukRing;
use crate::team::Team;
use crate::user::{User, UserSource};
use crate::vault::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Lifetimes an exploding message may have (`MinEphemeralContentLifetime`,
/// `MaxEphemeralContentLifetime`), seconds.
pub const MIN_LIFETIME: u64 = 30;
pub const MAX_LIFETIME: u64 = 7 * 86_400;
/// The official composer's choices, seconds (`set-explode-popup/hooks.tsx`).
pub const LIFETIMES: [u64; 7] = [30, 300, 3600, 6 * 3600, 86_400, 3 * 86_400, 7 * 86_400];

/// A duration (ms) the way the official app shows explosion countdowns and lifetimes
/// (`formatDurationShort`): `7d`, `6h`, `5m`, `30s`.
pub fn format_short(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    match s {
        s if s >= 86_400 => format!("{}d", s / 86_400),
        s if s >= 3600 => format!("{}h", s / 3600),
        s if s >= 60 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// A lifetime such as `30s`, `5m`, `1h`, `7d` or plain seconds, within 30 s..7 days.
pub fn parse_lifetime(s: &str) -> Option<u64> {
    let s = s.trim();
    let (n, unit) = match s.char_indices().last()? {
        (i, c) if c.is_ascii_alphabetic() => (&s[..i], c),
        _ => (s, 's'),
    };
    let unit = match unit.to_ascii_lowercase() {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return None,
    };
    let secs = n.parse::<u64>().ok()?.checked_mul(unit)?;
    (MIN_LIFETIME..=MAX_LIFETIME)
        .contains(&secs)
        .then_some(secs)
}

const DAY_MS: i64 = 86_400_000;
/// `EphemeralKeyGenInterval`: a new key per day.
pub const KEYGEN_INTERVAL_MS: i64 = DAY_MS;
/// `MaxEphemeralKeyStaleness`: statements older than this are not boxed for.
pub const MAX_STALENESS_MS: i64 = 38 * DAY_MS;
/// `MinEphemeralKeyLifetime` = max content lifetime + keygen interval.
pub const MIN_KEY_LIFETIME_MS: i64 = 8 * DAY_MS;
/// `EphemeralKeyMerkleFreshness`: the root every EK decision is based on.
pub const MERKLE_FRESHNESS: Duration = Duration::from_secs(30);
/// `LibCacheEntryLifetime`: how long the latest team EK generation is trusted without asking.
const LATEST_CACHE: Duration = Duration::from_secs(300);
/// `MaxTeamMembersForPairwiseMAC`.
pub const MAX_PAIRWISE_MEMBERS: usize = 100;
const MAX_RETRIES: usize = 5;

const REASON_DEVICE: &str = "Derived-Ephemeral-Device-NaCl-DH-1";
const REASON_USER: &str = "Derived-Ephemeral-User-NaCl-DH-1";
const REASON_TEAM: &str = "Derived-Ephemeral-Team-NaCl-DH-1";
const REASON_EXPLODING_CHAT: &str = "Derived-Ephemeral-Team-NaCl-SecretBox-ExplodingChat-1";

/// What a reader sees when it lacks a key (`DefaultHumanErrMsg`).
pub const UNAVAILABLE: &str = "This exploding message is not available";
/// `DeviceAfterEKErrMsg`.
pub const DEVICE_AFTER: &str = "because this device was created after the message was sent";

fn ek_err(m: impl std::fmt::Display) -> Error {
    Error::Ephemeral(m.to_string())
}

/// The DH key of an EK seed (`deriveDHKey`: DeriveFromSecret, then the raw Curve25519 secret).
fn ek_dh(seed: &[u8; 32], reason: &str) -> DhKey {
    DhKey::from_secret(&derive_from_secret(seed, reason))
}

/// The secretbox key of an exploding message body, from the team EK seed.
pub fn body_key(team_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive_from_secret(team_seed, REASON_EXPLODING_CHAT)
}

/// The kinds of statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Device,
    User,
    Team,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Device => "device",
            Kind::User => "user",
            Kind::Team => "team",
        }
    }
    fn reason(self) -> &'static str {
        match self {
            Kind::Device => REASON_DEVICE,
            Kind::User => REASON_USER,
            Kind::Team => REASON_TEAM,
        }
    }
}

/// `{Device,User,Team}EkMetadata`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EkMeta {
    /// Hex DH KID of the EK.
    pub kid: String,
    /// Hex hash of the Merkle root payload the key was made at.
    pub hash_meta: String,
    pub generation: u64,
    /// The root's ctime (ms): what ages the key.
    pub ctime: i64,
    /// Device EKs only: our local clock when we made it (ages it while offline).
    pub device_ctime: i64,
}

impl EkMeta {
    /// The statement JSON exactly as Go marshals it (field order of the Go structs).
    fn statement_json(&self, kind: Kind) -> String {
        let k = kind.name();
        let extra = if kind == Kind::Device {
            format!(",\"deviceCtime\":{}", self.device_ctime)
        } else {
            String::new()
        };
        format!(
            "{{\"current_{k}_ek_metadata\":{{\"{k}_ephemeral_dh_public\":\"{}\",\"hash_meta\":\"{}\",\"generation\":{},\"ctime\":{}{extra}}}}}",
            self.kid, self.hash_meta, self.generation, self.ctime
        )
    }

    fn from_statement(kind: Kind, payload: &[u8]) -> Result<EkMeta> {
        let j: Json = serde_json::from_slice(payload)?;
        let k = kind.name();
        let m = &j[format!("current_{k}_ek_metadata")];
        let s = |f: &str| m[f].as_str().map(str::to_string);
        let kid = s(&format!("{k}_ephemeral_dh_public"))
            .ok_or_else(|| ek_err(format!("{k} EK statement without a key")))?;
        Kid::from_hex(&kid)?;
        Ok(EkMeta {
            kid,
            hash_meta: s("hash_meta").unwrap_or_default(),
            generation: m["generation"]
                .as_u64()
                .ok_or_else(|| ek_err(format!("{k} EK statement without a generation")))?,
            ctime: m["ctime"].as_i64().unwrap_or(0),
            device_ctime: 0,
        })
    }

    fn new(kind: Kind, seed: &[u8; 32], generation: u64, root: &Root) -> EkMeta {
        EkMeta {
            kid: ek_dh(seed, kind.reason()).kid().to_hex(),
            hash_meta: hex::encode(root.hash_meta),
            generation,
            ctime: root.ctime.saturating_mul(1000),
            device_ctime: 0,
        }
    }
}

/// Sign a statement (`SignToString`: an attached version-1 `NaclSigInfo`, base64).
fn sign_statement(kind: Kind, meta: &EkMeta, key: &SigningKey) -> String {
    let mut si = key.sign_info_v0(meta.statement_json(kind).as_bytes());
    si.version = 1;
    si.to_armored()
}

/// Verify a statement's signature (`NaclVerifyAndExtract`); returns the signer and the metadata.
/// Who the signer must be is for the caller to check.
fn open_statement(kind: Kind, sig: &str) -> Result<(Kid, EkMeta)> {
    let si = NaclSigInfo::from_armored(sig)?;
    if !matches!(si.version, 0 | 1) {
        return Err(ek_err("unexpected EK statement signature version"));
    }
    let payload = si.verify()?;
    Ok((si.kid.clone(), EkMeta::from_statement(kind, payload)?))
}

/// Seal `seed` to an EK's DH KID from a fresh random key (`EncryptToString(seed, nil)`).
fn seal_seed(seed: &[u8; 32], to: &str) -> Result<String> {
    Ok(NaclEncryptionInfo::seal(seed, &DhKey::generate(), &Kid::from_hex(to)?)?.to_armored())
}

/// Open a seed box with an EK DH key and check it derives the signed KID of `meta`.
fn open_seed(boxed: &str, with: &DhKey, kind: Kind, meta: &EkMeta) -> Result<Zeroizing<[u8; 32]>> {
    let opened = NaclEncryptionInfo::from_armored(boxed)?
        .open(with)
        .map_err(|_| ek_err(format!("cannot open the {} EK box", kind.name())))?;
    let seed = secret32(&opened).ok_or_else(|| ek_err("EK seed is not 32 bytes"))?;
    if ek_dh(&seed, kind.reason()).kid().to_hex() != meta.kid {
        return Err(ek_err(format!(
            "{} EK seed does not match the signed key",
            kind.name()
        )));
    }
    Ok(seed)
}

// ---------------------------------------------------------------------------------------------
// The vault part

/// A device EK: the secret seed (never leaves this device) and its statement.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredDeviceEk {
    /// Hex seed.
    pub seed: SecretString,
    pub meta: EkMeta,
    /// Saved before its statement was posted and not known to be published (the post was
    /// interrupted or its outcome lost). Such a key does not count as our current one (so it
    /// never holds back a new one), but its seed is kept until normal expiry, since boxes may
    /// have been made for it; it is marked published once the server shows its statement.
    pub unpublished: bool,
}

/// A user or team EK boxed for us: openable only with the parent key of `parent_generation`
/// (our device EK for a user EK, our user EK for a team EK).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredBox {
    pub boxed: String,
    pub parent_generation: u64,
    pub meta: EkMeta,
}

/// The ephemeral keys of this device, kept in the vault.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EkVault {
    /// Our eldest seqno when these keys were made: an account reset drops them.
    pub eldest_seqno: u64,
    pub device: BTreeMap<u64, StoredDeviceEk>,
    pub user: BTreeMap<u64, StoredBox>,
    /// Team id -> generation -> box.
    pub team: BTreeMap<String, BTreeMap<u64, StoredBox>>,
}

impl EkVault {
    fn device_seed(&self, generation: u64) -> Result<Zeroizing<[u8; 32]>> {
        let d = self
            .device
            .get(&generation)
            .ok_or_else(|| ek_err(format!("device EK generation {generation} is gone")))?;
        let b = Zeroizing::new(hex::decode(d.seed.expose()).map_err(|_| ek_err("bad device EK"))?);
        secret32(&b).ok_or_else(|| ek_err("bad device EK"))
    }
}

/// Key `ctime`s by generation -> the generations that expired at `now` (`getExpiredGenerations`).
/// Each key lives [`MIN_KEY_LIFETIME_MS`] plus the gaps to the next `gaps` generations (each at
/// most [`MAX_STALENESS_MS`], which also stands in for a missing next generation): device EKs
/// use two gaps (a user EK boxed to one may be made a little later), user EKs one.
fn expired(ctimes: &BTreeMap<u64, i64>, now: i64, gaps: usize) -> Vec<u64> {
    let times: Vec<(u64, i64)> = ctimes.iter().map(|(g, c)| (*g, *c)).collect();
    let mut out = Vec::new();
    for (i, (g, c)) in times.iter().enumerate() {
        let mut offset = 0;
        for k in 0..gaps {
            offset += match (times.get(i + k), times.get(i + k + 1)) {
                (Some(a), Some(b)) => (b.1 - a.1).min(MAX_STALENESS_MS),
                _ => MAX_STALENESS_MS,
            };
        }
        if now - c >= MIN_KEY_LIFETIME_MS + offset {
            out.push(*g);
        }
    }
    out
}

pub fn expired_device_generations(ctimes: &BTreeMap<u64, i64>, now: i64) -> Vec<u64> {
    expired(ctimes, now, 2)
}

pub fn expired_user_generations(ctimes: &BTreeMap<u64, i64>, now: i64) -> Vec<u64> {
    expired(ctimes, now, 1)
}

/// A team EK box expires [`MIN_KEY_LIFETIME_MS`] after its key was made.
pub fn team_ek_expired(ctime: i64, now: i64) -> bool {
    now - ctime >= MIN_KEY_LIFETIME_MS
}

/// Team members that get team EKs: readers and up, and (unrestricted) bots.
fn full_member(role: crate::team::Role) -> bool {
    role > crate::team::Role::RestrictedBot
}

/// `keygenNeeded`: the key is a day old (by the root's clock).
pub fn keygen_needed(ctime: i64, root_ms: i64) -> bool {
    root_ms - ctime >= KEYGEN_INTERVAL_MS
}

/// `ctimeIsStale`: too old to box for.
pub fn is_stale(ctime: i64, root_ms: i64) -> bool {
    root_ms - ctime >= MAX_STALENESS_MS
}

/// `backgroundKeygenPossible`: in the last hour before a new key is needed.
fn renewal_due(ctime: i64, root_ms: i64) -> bool {
    let age = root_ms - ctime;
    (KEYGEN_INTERVAL_MS - 3_600_000..KEYGEN_INTERVAL_MS).contains(&age)
}

fn root_ms(root: &Root) -> i64 {
    root.ctime.saturating_mul(1000)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// `errFromAppStatus`: the server's "made before this device/member existed" and "stale" answers
/// to a box fetch mean we cannot have this key (a new one is made), not a failure.
fn from_app_status(e: Error) -> Error {
    match e {
        Error::Api { endpoint, status } if matches!(status.code, 2906..=2909) => ek_err(format!(
            "{}: no box for us (code {})",
            crate::error::op_name(&endpoint),
            status.code
        )),
        e => e,
    }
}

/// `IsEphemeralRetryableError`: races with other devices/members; try again.
fn retryable(e: &Error) -> bool {
    matches!(e, Error::Api { status, .. }
        if matches!(status.code, 1007 | 1008 | 2900..=2903))
}

// ---------------------------------------------------------------------------------------------
// The host: who we are, our caches and the vault

/// What the EK code needs from the session.
pub trait EkHost: UserSource {
    /// The EK part of the vault.
    fn ek_vault(&self) -> EkVault;
    /// Change the EK part of the vault (`f` reports whether it changed); durable on success.
    fn ek_update(
        &self,
        f: impl FnOnce(&mut EkVault) -> bool + Send + 'static,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Our verified user and per-user keys; `fresh` reloads them first.
    fn me(&self, fresh: bool) -> impl Future<Output = Result<(User, PukRing)>> + Send;
    /// A user reloaded from the server (not from a cache).
    fn user_fresh(&self, uid: &str) -> impl Future<Output = Result<User>> + Send;
    /// Keys may be published while the returned guard is held (not while a device revocation
    /// of ours is unsettled: they could be boxed for the device being revoked; and no
    /// revocation starts meanwhile). Hold it through the post.
    fn may_publish(&self) -> impl Future<Output = Result<Self::Fence>> + Send;
    type Fence: Send;
    /// A verified team with its keys; `fresh` reloads it.
    fn team(&self, id: &str, fresh: bool) -> impl Future<Output = Result<Arc<Team>>> + Send;
}

/// In-memory EK state of a session: locks and the latest team EK generations.
#[derive(Default)]
pub struct EkLib {
    keygen: tokio::sync::Mutex<()>,
    teams: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Team id -> (team EK generation, the PTK generation it was chosen under, when).
    latest: Mutex<HashMap<String, (u64, u32, Instant)>>,
}

impl EkLib {
    fn team_lock(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.teams
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_default()
            .clone()
    }
    /// The keygen lock (user EK generations): a revocation holds it while it makes and posts
    /// its user EK.
    pub async fn lock_keygen(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.keygen.lock().await
    }
    /// Forget the cached latest generation of a team (e.g. after a membership change).
    pub fn forget_team(&self, id: &str) {
        self.latest.lock().unwrap().remove(id);
    }
    /// Forget the cached latest generations of all teams.
    pub fn forget_teams(&self) {
        self.latest.lock().unwrap().clear();
    }
}

/// A team EK to encrypt with.
pub struct TeamEk {
    pub generation: u64,
    pub seed: Zeroizing<[u8; 32]>,
}

/// A new user EK, signed and boxed, ready to post.
pub struct NewUserEk {
    pub generation: u64,
    /// `{sig, boxes}` as `user/user_ek` and `key/multi`'s `user_ek` take them.
    pub section: Json,
    /// Our device's box, kept once posted.
    mine: Option<StoredBox>,
}

/// One EK operation context: the session's API, Merkle client, device and host.
pub struct Ek<'a, H> {
    pub api: &'a Api,
    pub merkle: &'a Merkle,
    pub device_id: &'a str,
    pub keys: &'a DeviceKeys,
    pub lib: &'a EkLib,
    pub host: &'a H,
}

#[derive(Deserialize)]
struct BoxReply {
    #[serde(rename = "box")]
    boxed: String,
    #[serde(default, alias = "device_ek_generation", alias = "user_ek_generation")]
    parent: u64,
    sig: String,
}

/// A user's latest EK statement as verified: `meta` is `None` if there is none, or if it is not
/// signed by the user's latest PUK (`wrongKID`: no usable user EK, but its generation counts).
struct UserStatement {
    meta: Option<EkMeta>,
    latest_generation: u64,
}

impl<H: EkHost> Ek<'_, H> {
    /// A Merkle root at most [`MERKLE_FRESHNESS`] old, verified and persisted by the session's
    /// Merkle client.
    async fn root(&self) -> Result<Root> {
        self.merkle.root(self.api, MERKLE_FRESHNESS).await
    }

    async fn get(&self, endpoint: &str, args: &[(&str, &str)]) -> Result<Json> {
        self.api
            .get_json(endpoint, args, Auth::Required, &[SC_OK])
            .await
    }

    async fn post(&self, endpoint: &str, args: &[(&str, &str)]) -> Result<Json> {
        self.api
            .post_form(endpoint, args, Auth::Required, &[SC_OK])
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Device and user EKs

    /// `KeygenIfNeeded`: publish a new device EK and/or user EK if ours are missing or a day
    /// old, then delete what expired (also when this fails).
    pub async fn keygen_if_needed(&self) -> Result<()> {
        let _g = self.lib.keygen.lock().await;
        let root = match self.root().await {
            Ok(r) => r,
            Err(e) => {
                let _ = self.cleanup(None).await;
                return Err(e);
            }
        };
        let r = self.keygen_locked(&root).await;
        let c = self.cleanup(Some(&root)).await;
        r.and(c)
    }

    async fn keygen_locked(&self, root: &Root) -> Result<()> {
        let mut last = Ok(());
        for _ in 0..MAX_RETRIES {
            last = self.keygen_once(root).await;
            match &last {
                Err(e) if retryable(e) => continue,
                _ => break,
            }
        }
        last
    }

    async fn keygen_once(&self, root: &Root) -> Result<()> {
        self.reconcile_device_eks().await?;
        if self.device_ek_needed(root) {
            self.publish_device_ek(root).await?;
        }
        if self.user_ek_needed(root).await? {
            self.publish_user_ek(root).await?;
        }
        Ok(())
    }

    fn device_ek_needed(&self, root: &Root) -> bool {
        let v = self.host.ek_vault();
        match v.device.values().rfind(|d| !d.unpublished) {
            None => true,
            Some(d) => keygen_needed(d.meta.ctime, root_ms(root)),
        }
    }

    /// Settle device EKs saved but not known to be published: one the server shows as our
    /// device's statement is published. Others stay unpublished (kept to expiry, never
    /// current). Asked only while an unpublished key is newer than every published one.
    async fn reconcile_device_eks(&self) -> Result<()> {
        let v = self.host.ek_vault();
        let newest_published = v
            .device
            .iter()
            .filter(|(_, d)| !d.unpublished)
            .map(|(g, _)| *g)
            .max();
        let pending = v
            .device
            .iter()
            .any(|(g, d)| d.unpublished && newest_published.is_none_or(|p| *g > p));
        if !pending {
            return Ok(());
        }
        let server = self.device_eks(true).await?;
        let Some(m) = server.get(self.device_id).cloned() else {
            return Ok(());
        };
        self.host
            .ek_update(move |v| match v.device.get_mut(&m.generation) {
                Some(d) if d.unpublished && d.meta.kid == m.kid => {
                    d.unpublished = false;
                    true
                }
                _ => false,
            })
            .await
    }

    /// `publishNewDeviceEK`: the seed is in the vault (marked unpublished) before the
    /// statement is posted.
    async fn publish_device_ek(&self, root: &Root) -> Result<()> {
        let seed = Zeroizing::new(random_bytes::<32>());
        let local = self.host.ek_vault().device.keys().next_back().copied();
        let generation = match local {
            Some(g) => g + 1,
            None => self.server_device_generation(root).await? + 1,
        };
        match self.post_device_ek(generation, &seed, root).await {
            Ok(()) => Ok(()),
            Err(_) => {
                let generation = self.server_device_generation(root).await? + 1;
                self.post_device_ek(generation, &seed, root).await
            }
        }
    }

    /// Post the device EK of `generation`: a key already kept for that generation (e.g. one
    /// whose publication was ambiguous) is posted again with its own seed and statement, never
    /// replaced; otherwise `seed` is saved (unpublished) and posted.
    async fn post_device_ek(&self, generation: u64, seed: &[u8; 32], root: &Root) -> Result<()> {
        let kept = self.host.ek_vault().device.get(&generation).cloned();
        let sig = match &kept {
            Some(d) => {
                if !d.unpublished {
                    return Ok(());
                }
                // Signed as first made (the statement carries no local creation time).
                let meta = EkMeta {
                    device_ctime: 0,
                    ..d.meta.clone()
                };
                sign_statement(Kind::Device, &meta, &self.keys.sig)
            }
            None => {
                let meta = EkMeta::new(Kind::Device, seed, generation, root);
                let sig = sign_statement(Kind::Device, &meta, &self.keys.sig);
                let stored = StoredDeviceEk {
                    seed: SecretString::new(hex::encode(seed)),
                    meta: EkMeta {
                        device_ctime: now_ms(),
                        ..meta
                    },
                    unpublished: true,
                };
                self.host
                    .ek_update(move |v| {
                        v.device.insert(generation, stored);
                        true
                    })
                    .await?;
                sig
            }
        };
        let posted = self
            .post(
                "user/device_ek",
                &[("sig", &sig), ("device_id", self.device_id)],
            )
            .await;
        match posted {
            Ok(_) => {
                self.host
                    .ek_update(move |v| match v.device.get_mut(&generation) {
                        Some(d) => {
                            d.unpublished = false;
                            true
                        }
                        None => false,
                    })
                    .await
            }
            // Definitively refused (an API status in a 2xx reply): a key made just now was
            // never published. A replayed kept key stays (unpublished, until normal expiry):
            // this refusal does not settle its first post.
            Err(e) if kept.is_none() && crate::provision::is_rejection(&e) => {
                let _ = self
                    .host
                    .ek_update(move |v| v.device.remove(&generation).is_some())
                    .await;
                Err(e)
            }
            // Outcome unknown: reconciled on the next keygen.
            Err(e) => Err(e),
        }
    }

    /// The latest statement of each of our devices (`allDeviceEKMetadataMaybeStale`): every
    /// signature must be by the signing key of one of our own live devices. With `fresh` (to
    /// box new secrets) our sigchain is reloaded against a fresh Merkle root first, and
    /// statements by keys that are not live devices then are left out.
    async fn device_eks(&self, fresh: bool) -> Result<BTreeMap<String, EkMeta>> {
        let r = self.get("user/device_eks", &[]).await?;
        let sigs: Vec<&str> = r["sigs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .collect();
        let devices = |me: &User| -> HashMap<Kid, String> {
            me.keys
                .values()
                .filter(|k| me.is_active_sibkey(&k.kid))
                .filter_map(|k| Some((k.kid.clone(), me.kid_to_device.get(&k.kid)?.clone())))
                .collect()
        };
        let (me, _) = self.host.me(fresh).await?;
        let mut by_kid = devices(&me);
        let mut reloaded = fresh;
        let mut out = BTreeMap::new();
        for sig in sigs {
            let (signer, meta) = open_statement(Kind::Device, sig)?;
            if !by_kid.contains_key(&signer) && !reloaded {
                by_kid = devices(&self.host.me(true).await?.0);
                reloaded = true;
            }
            let Some(device) = by_kid.get(&signer) else {
                if fresh {
                    continue;
                }
                return Err(ek_err(format!("device EK signed by unknown key {signer}")));
            };
            out.insert(device.clone(), meta);
        }
        Ok(out)
    }

    async fn server_device_generation(&self, _root: &Root) -> Result<u64> {
        Ok(self
            .device_eks(false)
            .await?
            .get(self.device_id)
            .map_or(0, |m| m.generation))
    }

    /// `fetchUserEKStatement` for `user`, checked against its latest PUK (`fresh_user` reloads
    /// it once on a mismatch).
    async fn user_statement(
        &self,
        user: &User,
        fresh_user: impl AsyncFnOnce() -> Result<User>,
    ) -> Result<UserStatement> {
        let r = self.get("user/user_ek", &[("uids", &user.uid)]).await?;
        let sigs = r["sigs"].as_object().cloned().unwrap_or_default();
        if sigs.is_empty() {
            return Ok(UserStatement {
                meta: None,
                latest_generation: 0,
            });
        }
        if sigs.len() != 1 {
            return Err(ek_err("several user EK statements returned"));
        }
        let sig = sigs
            .get(&user.uid)
            .and_then(Json::as_str)
            .ok_or_else(|| ek_err("user EK statement of another user returned"))?;
        self.check_user_statement(user, sig, fresh_user).await
    }

    /// `verifySigWithLatestPUK`.
    async fn check_user_statement(
        &self,
        user: &User,
        sig: &str,
        fresh_user: impl AsyncFnOnce() -> Result<User>,
    ) -> Result<UserStatement> {
        let (signer, meta) = open_statement(Kind::User, sig)?;
        let latest = |u: &User| u.latest_puk().is_some_and(|p| p.sig_kid == signer);
        let ok = latest(user) || latest(&fresh_user().await?);
        Ok(UserStatement {
            latest_generation: meta.generation,
            meta: ok.then_some(meta),
        })
    }

    async fn my_statement(&self) -> Result<UserStatement> {
        let (me, _) = self.host.me(false).await?;
        self.user_statement(&me, async || Ok(self.host.me(true).await?.0))
            .await
    }

    /// `newUserEKNeeded`.
    async fn user_ek_needed(&self, root: &Root) -> Result<bool> {
        let st = self.my_statement().await?;
        let Some(meta) = st.meta else {
            return Ok(true);
        };
        match self.user_ek(meta.generation).await {
            Ok(_) => Ok(keygen_needed(meta.ctime, root_ms(root))),
            Err(Error::Ephemeral(_)) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// `publishNewUserEK`: signed with our latest PUK, boxed for every non-stale device EK of
    /// our devices, by our sigchain as reloaded against a fresh Merkle root (a replayed
    /// statement of a revoked device or an old PUK gets nothing).
    async fn publish_user_ek(&self, root: &Root) -> Result<()> {
        let _fence = self.host.may_publish().await?;
        let (me, puks) = self.host.me(true).await?;
        let (_, puk) = puks
            .latest()
            .ok_or_else(|| ek_err("a per-user key is needed to make ephemeral keys"))?;
        if me.latest_puk().map(|p| &p.sig_kid) != Some(&puk.sig.kid()) {
            return Err(ek_err(
                "our per-user key secrets are not the latest generation",
            ));
        }
        let ek = self.prepare_user_ek(&me, root, &puk.sig, None).await?;
        let boxes = serde_json::to_string(&ek.section["boxes"])?;
        let sig = ek.section["sig"].as_str().unwrap_or_default().to_string();
        self.post("user/user_ek", &[("sig", &sig), ("boxes", &boxes)])
            .await?;
        self.store_user_ek(ek).await
    }

    /// `prepareNewUserEK`: the next user EK of `me` (whose latest statement must be signed by
    /// its latest PUK to count as valid), signed by `puk_sig`, boxed for our devices' non-stale
    /// device EKs except `skip`'s.
    async fn prepare_user_ek(
        &self,
        me: &User,
        root: &Root,
        puk_sig: &SigningKey,
        skip: Option<&str>,
    ) -> Result<NewUserEk> {
        let st = self.user_statement(me, async || Ok(me.clone())).await?;
        let generation = st.meta.map_or(st.latest_generation, |m| m.generation) + 1;
        let seed = Zeroizing::new(random_bytes::<32>());
        let meta = EkMeta::new(Kind::User, &seed, generation, root);
        let sig = sign_statement(Kind::User, &meta, puk_sig);
        let mut boxes = Vec::new();
        let mut mine = None;
        for (device, d) in self.device_eks(true).await? {
            if is_stale(d.ctime, root_ms(root)) || skip == Some(device.as_str()) {
                continue;
            }
            let boxed = seal_seed(&seed, &d.kid)?;
            if device == self.device_id {
                mine = Some(StoredBox {
                    boxed: boxed.clone(),
                    parent_generation: d.generation,
                    meta: meta.clone(),
                });
            }
            boxes.push(serde_json::json!({
                "box": boxed,
                "recipient_generation": d.generation,
                "recipient_device_id": device,
            }));
        }
        Ok(NewUserEk {
            generation,
            section: serde_json::json!({"sig": sig, "boxes": boxes}),
            mine,
        })
    }

    /// Keep our box of a user EK that was posted.
    pub async fn store_user_ek(&self, ek: NewUserEk) -> Result<()> {
        if let Some(b) = ek.mine {
            let generation = ek.generation;
            self.host
                .ek_update(move |v| {
                    v.user.insert(generation, b);
                    true
                })
                .await?;
        }
        Ok(())
    }

    /// The user EK a device revocation posts with the new per-user key (Go's `RevokeEngine`):
    /// signed by the new PUK's signing key, boxed for the device EKs of our devices except the
    /// one being revoked. `None` if no device would get it. The caller holds the keygen lock
    /// ([`EkLib::lock_keygen`]) until it is posted, so the generation is not raced.
    pub async fn user_ek_for_revoke(
        &self,
        me: &User,
        root: &Root,
        new_puk_sig: &SigningKey,
        revoking: &str,
        _keygen: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<Option<NewUserEk>> {
        let ek = self
            .prepare_user_ek(me, root, new_puk_sig, Some(revoking))
            .await?;
        let has = ek.section["boxes"]
            .as_array()
            .is_some_and(|b| !b.is_empty());
        Ok(has.then_some(ek))
    }

    /// Our user EK seed of `generation` (`UserEKBoxStorage.Get`): from the vault, else fetched
    /// (the statement must be signed by one of our per-user keys) and stored.
    async fn user_ek(&self, generation: u64) -> Result<Zeroizing<[u8; 32]>> {
        let v = self.host.ek_vault();
        if let Some(b) = v.user.get(&generation) {
            let dh = ek_dh(&*v.device_seed(b.parent_generation)?, REASON_DEVICE);
            return open_seed(&b.boxed, &dh, Kind::User, &b.meta);
        }
        let g = generation.to_string();
        let r = self
            .get(
                "user/user_ek_box",
                &[("generation", &g), ("recipient_device_id", self.device_id)],
            )
            .await
            .map_err(from_app_status)?;
        if r["result"].is_null() {
            return Err(ek_err(format!(
                "no user EK generation {generation} boxed for this device"
            )));
        }
        let b: BoxReply = serde_json::from_value(r["result"].clone())?;
        let (signer, meta) = open_statement(Kind::User, &b.sig)?;
        let ours = |u: &User| u.puks.values().any(|p| p.sig_kid == signer);
        if !ours(&self.host.me(false).await?.0) && !ours(&self.host.me(true).await?.0) {
            return Err(ek_err("user EK not signed by one of our per-user keys"));
        }
        if meta.generation != generation {
            return Err(ek_err("user EK box of another generation"));
        }
        let dh = ek_dh(&*v.device_seed(b.parent)?, REASON_DEVICE);
        let seed = open_seed(&b.boxed, &dh, Kind::User, &meta)?;
        let stored = StoredBox {
            boxed: b.boxed,
            parent_generation: b.parent,
            meta,
        };
        self.host
            .ek_update(move |v| {
                v.user.insert(generation, stored);
                true
            })
            .await?;
        Ok(seed)
    }

    // -----------------------------------------------------------------------------------------
    // Team EKs

    /// `fetchTeamEKStatement` checked against the team's latest PTK (one forced reload on a
    /// mismatch). Returns (statement if valid, its generation even if not, wrong signer).
    async fn team_statement(&self, team_id: &str) -> Result<(Option<EkMeta>, u64, bool)> {
        let r = self.get("team/team_ek", &[("team_id", team_id)]).await?;
        let Some(sig) = r["sig"].as_str() else {
            return Ok((None, 0, false));
        };
        let (signer, meta) = open_statement(Kind::Team, sig)?;
        let latest = |t: &Team| {
            t.ptks
                .get(&t.latest_generation())
                .is_some_and(|p| p.sig_kid == signer)
        };
        let ok = latest(&*self.host.team(team_id, false).await?)
            || latest(&*self.host.team(team_id, true).await?);
        let generation = meta.generation;
        Ok((ok.then_some(meta), generation, !ok))
    }

    /// `fetchTeamMemberStatements` + `activeUserEKMetadata`: the current user EK of every member
    /// the server lists, each checked against `team` (loaded fresh) and the member's latest PUK
    /// (the member's sigchain reloaded against a fresh Merkle root), without stale ones.
    /// Restricted bots are not members for this: they get teambot keys, never team EKs.
    async fn member_statements(
        &self,
        team: &Team,
        root: &Root,
    ) -> Result<BTreeMap<String, EkMeta>> {
        let r = self
            .get("team/member_eks", &[("team_id", &team.id)])
            .await?;
        let sigs = r["sigs"].as_object().cloned().unwrap_or_default();
        let mut out = BTreeMap::new();
        for (uid, sig) in sigs {
            let Some(sig) = sig.as_str() else { continue };
            let Ok(user) = self.host.user_fresh(&uid).await else {
                continue;
            };
            let uv = format!("{uid}%{}", user.subchain_start);
            if !full_member(team.role(&uv)) {
                continue;
            }
            let st = self
                .check_user_statement(&user, sig, async || Ok(user.clone()))
                .await?;
            match st.meta {
                Some(m) if !is_stale(m.ctime, root_ms(root)) => {
                    out.insert(uid, m);
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// `publishNewTeamEK`: signed with the team's latest PTK, boxed for every member's current
    /// user EK. Returns the new generation.
    async fn publish_team_ek(&self, team_id: &str, root: &Root) -> Result<u64> {
        let _fence = self.host.may_publish().await?;
        let team = self.host.team(team_id, true).await?;
        let signer = team.signing_key()?;
        let members = self.member_statements(&team, root).await?;
        let (prev, latest, _) = self.team_statement(team_id).await?;
        let generation = prev.map_or(latest, |m| m.generation) + 1;
        let seed = Zeroizing::new(random_bytes::<32>());
        let meta = EkMeta::new(Kind::Team, &seed, generation, root);
        let sig = sign_statement(Kind::Team, &meta, &signer);
        let me = self.host.me(false).await?.0.uid;
        let mut boxes = Vec::new();
        let mut mine = None;
        for (uid, u) in &members {
            let boxed = seal_seed(&seed, &u.kid)?;
            if *uid == me {
                mine = Some(StoredBox {
                    boxed: boxed.clone(),
                    parent_generation: u.generation,
                    meta: meta.clone(),
                });
            }
            boxes.push(serde_json::json!({
                "box": boxed,
                "recipient_generation": u.generation,
                "recipient_uid": uid,
            }));
        }
        let boxes = serde_json::to_string(&boxes)?;
        self.post(
            "team/team_ek",
            &[("team_id", team_id), ("sig", &sig), ("boxes", &boxes)],
        )
        .await?;
        if let Some(b) = mine {
            let id = team_id.to_string();
            self.host
                .ek_update(move |v| {
                    v.team.entry(id).or_default().insert(generation, b);
                    true
                })
                .await?;
        }
        Ok(generation)
    }

    /// The team EK seed of `generation` (`GetTeamEK` / `TeamEKBoxStorage.Get`): our box from
    /// the vault, else fetched (its statement must be signed by one of the team's PTKs) and
    /// stored; opened with our user EK.
    pub async fn team_ek(&self, team_id: &str, generation: u64) -> Result<Zeroizing<[u8; 32]>> {
        let stored = self
            .host
            .ek_vault()
            .team
            .get(team_id)
            .and_then(|t| t.get(&generation))
            .cloned();
        if let Some(b) = stored {
            let user = self.user_ek(b.parent_generation).await?;
            return open_seed(&b.boxed, &ek_dh(&user, REASON_USER), Kind::Team, &b.meta);
        }
        let g = generation.to_string();
        let r = self
            .get(
                "team/team_ek_box",
                &[("team_id", team_id), ("generation", &g)],
            )
            .await
            .map_err(from_app_status)?;
        if r["result"].is_null() {
            return Err(ek_err(format!(
                "no team EK generation {generation} boxed for us"
            )));
        }
        let b: BoxReply = serde_json::from_value(r["result"].clone())?;
        let (signer, meta) = open_statement(Kind::Team, &b.sig)?;
        let ptk = |t: &Team| t.ptks.values().any(|p| p.sig_kid == signer);
        if !ptk(&*self.host.team(team_id, false).await?)
            && !ptk(&*self.host.team(team_id, true).await?)
        {
            return Err(ek_err("team EK not signed by one of the team's keys"));
        }
        if meta.generation != generation {
            return Err(ek_err("team EK box of another generation"));
        }
        let user = self.user_ek(b.parent).await?;
        let seed = open_seed(&b.boxed, &ek_dh(&user, REASON_USER), Kind::Team, &meta)?;
        let id = team_id.to_string();
        let stored = StoredBox {
            boxed: b.boxed,
            parent_generation: b.parent,
            meta,
        };
        self.host
            .ek_update(move |v| {
                v.team.entry(id).or_default().insert(generation, stored);
                true
            })
            .await?;
        Ok(seed)
    }

    /// The team EK to encrypt with (`GetOrCreateLatestTeamEK`): our device and user EKs are
    /// made first if needed, then a new team EK if the team has none signed by its latest PTK,
    /// we cannot open it, or it is a day old.
    pub async fn latest_team_ek(&self, team_id: &str) -> Result<TeamEk> {
        let lock = self.lib.team_lock(team_id);
        let mut last = Err(ek_err("no attempt"));
        for attempt in 0..MAX_RETRIES {
            let _g = lock.lock().await;
            last = self.latest_team_ek_once(team_id, attempt > 0).await;
            match &last {
                Err(e) if retryable(e) => continue,
                _ => break,
            }
        }
        last
    }

    async fn latest_team_ek_once(&self, team_id: &str, fresh: bool) -> Result<TeamEk> {
        // The cached choice holds only while the team's key is the one it was made under: a
        // removal rotates the PTK, and the next send then needs a team EK the removed member
        // never got.
        let ptk = self.host.team(team_id, fresh).await?.latest_generation();
        let cached = self
            .lib
            .latest
            .lock()
            .unwrap()
            .get(team_id)
            .filter(|(_, p, at)| *p == ptk && at.elapsed() < LATEST_CACHE)
            .map(|(g, _, _)| *g);
        match cached {
            Some(generation) => match self.team_ek(team_id, generation).await {
                Ok(seed) => return Ok(TeamEk { generation, seed }),
                Err(_) => self.lib.forget_team(team_id),
            },
            None => self.lib.forget_team(team_id),
        }
        let root = self.root().await?;
        {
            let _g = self.lib.keygen.lock().await;
            self.keygen_locked(&root).await?;
        }
        let (statement, _, _) = self.team_statement(team_id).await?;
        let current = match statement {
            Some(m) => match self.team_ek(team_id, m.generation).await {
                Ok(seed) => Some((m, seed)),
                Err(Error::Ephemeral(_)) => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        let (generation, seed) = match current {
            Some((m, seed)) if !keygen_needed(m.ctime, root_ms(&root)) => {
                if renewal_due(m.ctime, root_ms(&root)) {
                    // Go renews in the background here; the current key stays usable.
                    match self.publish_team_ek(team_id, &root).await {
                        Ok(g) => (g, self.team_ek(team_id, g).await?),
                        Err(_) => (m.generation, seed),
                    }
                } else {
                    (m.generation, seed)
                }
            }
            _ => {
                let g = self.publish_team_ek(team_id, &root).await?;
                (g, self.team_ek(team_id, g).await?)
            }
        };
        self.lib
            .latest
            .lock()
            .unwrap()
            .insert(team_id.to_string(), (generation, ptk, Instant::now()));
        let _ = self.cleanup(Some(&root)).await;
        Ok(TeamEk { generation, seed })
    }

    // -----------------------------------------------------------------------------------------
    // Deletion

    /// Delete expired keys (`DeleteExpired` of the three stores) at the root's time. Without a
    /// root only device EKs go, by the local clock and their local creation time, so this also
    /// works offline. A changed eldest seqno (account reset) drops everything.
    pub async fn cleanup(&self, root: Option<&Root>) -> Result<()> {
        let eldest = self
            .host
            .me(false)
            .await
            .map(|(u, _)| u.subchain_start)
            .ok();
        let now = root.map(root_ms);
        self.host
            .ek_update(move |v| prune(v, eldest, now, now_ms()))
            .await
    }
}

/// The deletions of [`Ek::cleanup`] applied to `v`; returns whether anything changed.
/// `root_now` is the fresh root's time (ms), `local_now` the local clock.
pub fn prune(v: &mut EkVault, eldest: Option<u64>, root_now: Option<i64>, local_now: i64) -> bool {
    let before = v.clone();
    if let Some(e) = eldest {
        if v.eldest_seqno != 0 && v.eldest_seqno != e {
            *v = EkVault::default();
        }
        v.eldest_seqno = e;
    }
    let device: BTreeMap<u64, i64> = v
        .device
        .iter()
        .map(|(g, d)| {
            let c = match root_now {
                None if d.meta.device_ctime > 0 => d.meta.device_ctime,
                _ => d.meta.ctime,
            };
            (*g, c)
        })
        .collect();
    for g in expired_device_generations(&device, root_now.unwrap_or(local_now)) {
        v.device.remove(&g);
    }
    if let Some(now) = root_now {
        let user: BTreeMap<u64, i64> = v.user.iter().map(|(g, b)| (*g, b.meta.ctime)).collect();
        for g in expired_user_generations(&user, now) {
            v.user.remove(&g);
        }
        for t in v.team.values_mut() {
            t.retain(|_, b| !team_ek_expired(b.meta.ctime, now));
        }
        v.team.retain(|_, t| !t.is_empty());
    }
    *v != before
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: i64 = 3_600_000;

    #[test]
    fn a_box_made_before_this_device_means_a_new_key() {
        let api = |code| Error::Api {
            endpoint: "user/user_ek_box".into(),
            status: crate::error::ApiStatus {
                code,
                name: String::new(),
                desc: String::new(),
                http: 200,
            },
        };
        // DeviceAfterEK, MemberAfterEK, DeviceStale, UserStale: regenerate (Go's
        // errFromAppStatus); anything else stays an error.
        for code in 2906..=2909 {
            assert!(matches!(from_app_status(api(code)), Error::Ephemeral(_)));
        }
        assert!(matches!(from_app_status(api(2902)), Error::Api { .. }));
    }

    #[test]
    fn lifetimes_parse_and_format_like_the_app() {
        assert_eq!(parse_lifetime("5m"), Some(300));
        assert_eq!(parse_lifetime("7d"), Some(MAX_LIFETIME));
        assert_eq!(parse_lifetime("30"), Some(30));
        assert_eq!(parse_lifetime("29s"), None);
        assert_eq!(parse_lifetime("8d"), None);
        assert_eq!(parse_lifetime("1w"), None);
        let shown: Vec<String> = LIFETIMES
            .iter()
            .map(|l| format_short(*l as i64 * 1000))
            .collect();
        assert_eq!(shown, ["30s", "5m", "1h", "6h", "1d", "3d", "7d"]);
        assert_eq!(format_short(59_999), "59s");
    }

    #[test]
    fn statement_json_matches_go() {
        let m = EkMeta {
            kid: "0121aa".into(),
            hash_meta: "bb".into(),
            generation: 3,
            ctime: 1797285750000,
            device_ctime: 0,
        };
        assert_eq!(
            m.statement_json(Kind::Device),
            r#"{"current_device_ek_metadata":{"device_ephemeral_dh_public":"0121aa","hash_meta":"bb","generation":3,"ctime":1797285750000,"deviceCtime":0}}"#
        );
        assert_eq!(
            m.statement_json(Kind::Team),
            r#"{"current_team_ek_metadata":{"team_ephemeral_dh_public":"0121aa","hash_meta":"bb","generation":3,"ctime":1797285750000}}"#
        );
    }

    #[test]
    fn statement_round_trip_and_live_device_sig() {
        let key = SigningKey::from_seed(&[7; 32]);
        let seed = [9u8; 32];
        let meta = EkMeta {
            kid: ek_dh(&seed, REASON_USER).kid().to_hex(),
            hash_meta: "00".repeat(32),
            generation: 2,
            ctime: 5,
            device_ctime: 0,
        };
        let sig = sign_statement(Kind::User, &meta, &key);
        let (signer, got) = open_statement(Kind::User, &sig).unwrap();
        assert_eq!(signer, key.kid());
        assert_eq!(got, meta);
        assert!(open_statement(Kind::Team, &sig).is_err());

        // A statement made by the official client (test account A's device, from
        // `user/device_eks`).
        let live = "hKRib2R5hqhkZXRhY2hlZMOpaGFzaF90eXBlCqNrZXnEIwEgPel7aUAIuKYUm7MfVD54Jab8zbNVT7Ulof/m3OtqtJYKp3BheWxvYWTFAQp7ImN1cnJlbnRfZGV2aWNlX2VrX21ldGFkYXRhIjp7ImRldmljZV9lcGhlbWVyYWxfZGhfcHVibGljIjoiMDEyMTA3YjU1M2M5YTI1ZGY3ODVkNGM3Njg3YzQ2NzcxM2I3NTNhMjc1MjNmMTNkOWRhOGJhNzIwOTkxMjQ2YzJhNWQwYSIsImhhc2hfbWV0YSI6IjY2ZmE0ZWZmNjNlMDg0NTU5ZGU2NDQ4Mjc3NTQ5NmQ3MjIzZjEyYTgwYWYyMjk2MjlmNDZjMTY5ODFiYTJiNWQiLCJnZW5lcmF0aW9uIjoxLCJjdGltZSI6MTc5NzI4NTc1MDAwMCwiZGV2aWNlQ3RpbWUiOjB9faNzaWfEQHxrAzj/+NPCojDmmL0xLLWlflhN+ltjJ4mVoxiQZSj9WZD4k980oysic0Now8ZapuS7ssuiLivqmZkk7VnM2w2oc2lnX3R5cGUgpGhhc2iCpHR5cGUIpXZhbHVlxCB46UDfY/4veuT2Ut/nbyjj3q+EhB+iXjRSRy4AJPCWH6N0YWfNAgKndmVyc2lvbgE=";
        let (_, m) = open_statement(Kind::Device, live).unwrap();
        assert_eq!(m.generation, 1);
        assert_eq!(m.ctime, 1797285750000);
        // Our encoding of the same payload is byte-identical (signatures are over our bytes).
        let si = NaclSigInfo::from_armored(live).unwrap();
        assert_eq!(m.statement_json(Kind::Device).as_bytes(), &si.payload[..]);
    }

    #[test]
    fn seed_boxes_check_the_signed_key() {
        let seed = Zeroizing::new([3u8; 32]);
        let device = [4u8; 32];
        let dh = ek_dh(&device, REASON_DEVICE);
        let meta = EkMeta {
            kid: ek_dh(&seed, REASON_USER).kid().to_hex(),
            ..Default::default()
        };
        let boxed = seal_seed(&seed, &dh.kid().to_hex()).unwrap();
        assert_eq!(*open_seed(&boxed, &dh, Kind::User, &meta).unwrap(), *seed);
        let wrong = EkMeta {
            kid: ek_dh(&[5; 32], REASON_USER).kid().to_hex(),
            ..Default::default()
        };
        assert!(open_seed(&boxed, &dh, Kind::User, &wrong).is_err());
        assert!(open_seed(&boxed, &ek_dh(&[6; 32], REASON_DEVICE), Kind::User, &meta).is_err());
    }

    #[test]
    fn expiry_follows_go() {
        let day = 24 * H;
        // One device EK: 8 days + 2 * 38 days.
        let one = BTreeMap::from([(1, 0)]);
        assert!(
            expired_device_generations(&one, MIN_KEY_LIFETIME_MS + 2 * MAX_STALENESS_MS - 1)
                .is_empty()
        );
        assert_eq!(
            expired_device_generations(&one, MIN_KEY_LIFETIME_MS + 2 * MAX_STALENESS_MS),
            vec![1]
        );
        // Daily keys: generation 1 goes 8 days + 1 day + 1 day after it was made.
        let daily: BTreeMap<u64, i64> = (1..=12).map(|g| (g, (g as i64 - 1) * day)).collect();
        assert!(expired_device_generations(&daily, 10 * day - 1).is_empty());
        assert_eq!(expired_device_generations(&daily, 10 * day), vec![1]);
        assert_eq!(expired_device_generations(&daily, 11 * day), vec![1, 2]);
        // User EKs: one gap.
        assert_eq!(expired_user_generations(&daily, 9 * day), vec![1]);
        assert!(expired_user_generations(&daily, 9 * day - 1).is_empty());
        // Team EKs: 8 days.
        assert!(!team_ek_expired(0, 8 * day - 1));
        assert!(team_ek_expired(0, 8 * day));
        // Keygen after a day, renewal in the last hour, stale after 38 days.
        assert!(!keygen_needed(0, day - 1));
        assert!(keygen_needed(0, day));
        assert!(renewal_due(0, day - H) && !renewal_due(0, day - H - 1) && !renewal_due(0, day));
        assert!(is_stale(0, 38 * day) && !is_stale(0, 38 * day - 1));
    }

    #[test]
    fn recipients_and_publication_state() {
        use crate::team::Role;
        // Restricted bots get teambot keys, never team EKs.
        assert!(!full_member(Role::None) && !full_member(Role::RestrictedBot));
        assert!(full_member(Role::Bot) && full_member(Role::Reader));
        // Device EKs stored before publication was tracked count as published.
        let old: StoredDeviceEk = serde_json::from_str(r#"{"seed":"00","meta":{}}"#).unwrap();
        assert!(!old.unpublished);
    }

    #[test]
    fn prune_deletes_offline_by_local_time_and_on_reset() {
        let day = 24 * H;
        let dev = |ctime, device_ctime| StoredDeviceEk {
            seed: SecretString::new("00".repeat(32)),
            meta: EkMeta {
                ctime,
                device_ctime,
                ..Default::default()
            },
            unpublished: false,
        };
        let boxed = |ctime| StoredBox {
            meta: EkMeta {
                ctime,
                ..Default::default()
            },
            ..Default::default()
        };
        let v = EkVault {
            eldest_seqno: 1,
            device: BTreeMap::from([(1, dev(0, day)), (2, dev(day, 2 * day))]),
            user: BTreeMap::from([(1, boxed(0))]),
            team: BTreeMap::from([(
                "t".into(),
                BTreeMap::from([(1, boxed(0)), (2, boxed(5 * day))]),
            )]),
        };
        // Offline: device EK 1 by its local ctime (day 1) needs 8 + 1 + 38 days.
        let late = day + MIN_KEY_LIFETIME_MS + day + MAX_STALENESS_MS;
        assert!(!prune(&mut v.clone(), Some(1), None, late - 1));
        let mut off = v.clone();
        assert!(prune(&mut off, Some(1), None, late));
        assert_eq!(off.device.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert_eq!(off.user.len(), 1, "user/team boxes need a root");
        // With a root: team EK 1 after 8 days, user EK 1 after 8 + 38 days.
        let mut on = v.clone();
        assert!(prune(&mut on, Some(1), Some(8 * day), 0));
        assert_eq!(on.team["t"].keys().copied().collect::<Vec<_>>(), vec![2]);
        assert_eq!(on.user.len(), 1);
        // A reset wipes everything.
        let mut reset = v.clone();
        assert!(prune(&mut reset, Some(7), Some(0), 0));
        assert!(reset.device.is_empty() && reset.user.is_empty() && reset.team.is_empty());
        assert_eq!(reset.eldest_seqno, 7);
    }
}
