//! Users: `user/lookup`, `sig/get` and sigchain replay/verification (auth-keys.md §4).
//!
//! Policy (stricter than Go where cheap): every unstubbed NaCl link's signature is verified, and its signer
//! must be an active sibkey at that point of the replay. PGP-signed links (old accounts, identify.md §1)
//! are verified with the user's PGP key when Go verifies them (key changes, revocations, the last link).
//! [`load_user`] anchors the chain in the Merkle tree (docs/protocol/merkle.md §4.1): the replayed tail
//! is the leaf's, and the eldest KID and reset state are the leaf's. TOFU pins stay as defence in depth.

use crate::api::{Api, Auth, SC_DELETED, SC_NOT_FOUND, SC_OK};
use crate::crypto::{Kid, NaclSigInfo, b64_decode, sha256};
use crate::error::{Error, Result, chain_err, decode_err};
use crate::merkle::{Merkle, UserLeaf};
use crate::msgpack;
use crate::pgp::PgpKey;
use serde_json::Value as Json;
use std::collections::{BTreeMap, HashMap, HashSet};

pub type LinkId = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    Revoked,
}

/// A sibkey or subkey of the user's current subchain.
#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub kid: Kid,
    pub sibkey: bool,
    pub status: KeyStatus,
    pub parent: Option<Kid>,
    pub delegated_ctime: i64,
    /// (seqno, ctime) of the revoking link.
    pub revoked_at: Option<(u64, i64)>,
}

#[derive(Clone, Debug, Default)]
pub struct Device {
    pub id: String,
    pub name: String,
    /// `desktop`, `mobile`, `backup` (paper key).
    pub typ: String,
    pub status: i64,
}

/// A per-user-key generation as published by a `per_user_key` link.
#[derive(Clone, Debug)]
pub struct PukPublic {
    pub generation: u32,
    pub sig_kid: Kid,
    pub enc_kid: Kid,
    pub seqno: u64,
    pub signed_by: Kid,
}

/// A user whose sigchain has been replayed and verified.
#[derive(Clone, Debug, Default)]
pub struct User {
    pub uid: String,
    pub username: String,
    /// Eldest KID of the current subchain; `None` if the account was reset and has no links since.
    pub eldest: Option<Kid>,
    pub keys: BTreeMap<Kid, KeyInfo>,
    pub devices: BTreeMap<String, Device>,
    pub kid_to_device: HashMap<Kid, String>,
    pub puks: BTreeMap<u32, PukPublic>,
    /// (seqno, link id) of the last link of the whole chain.
    pub tail: Option<(u64, LinkId)>,
    /// Link ids of the whole chain, index = seqno - 1 (proves a pinned tail is included).
    pub link_ids: Vec<LinkId>,
    /// Seqno of the first link of the current subchain.
    pub subchain_start: u64,
    /// Lowercase hex fingerprints of the active PGP sibkeys (by KID).
    pub pgp_fingerprints: BTreeMap<Kid, String>,
    /// Incarnations from before account resets, oldest first: their keys and devices as their
    /// subchains left them (Go's `PastIncarnations`). Only to recognise old messages; the
    /// account's keys are those of the current subchain. Incarnations whose replay fails are
    /// left out.
    pub past: Vec<User>,
    /// For a past incarnation: when the account was reset after it (seconds), from the
    /// Merkle-anchored reset chain; `None` if not known.
    pub reset_ctime: Option<i64>,
    /// For a past incarnation: the Merkle root seqno of the reset that ended it (from the
    /// Merkle-anchored reset chain); `None` if not known.
    pub reset_merkle_seqno: Option<u64>,
    /// Account resets so far, from the Merkle leaf's reset chain (a reset may add no sigchain
    /// link, so the tail alone does not show it).
    pub resets: u64,
}

impl User {
    /// Where this Merkle-anchored snapshot stands in the account's history: (resets, chain
    /// length). Neither ever goes down; a snapshot that differs in either is another state.
    pub fn version(&self) -> (u64, Option<(u64, LinkId)>) {
        (self.resets, self.tail)
    }

    /// Whether snapshot `self` may replace one at `prev` (never backwards: no fewer resets, no
    /// shorter chain).
    pub fn not_older_than(&self, prev: &(u64, Option<(u64, LinkId)>)) -> bool {
        let seqno = |t: &Option<(u64, LinkId)>| t.map_or(0, |(s, _)| s);
        self.resets >= prev.0 && seqno(&self.tail) >= seqno(&prev.1)
    }

    pub fn is_active_sibkey(&self, kid: &Kid) -> bool {
        self.keys
            .get(kid)
            .is_some_and(|k| k.sibkey && k.status == KeyStatus::Active)
    }
    pub fn is_active_subkey(&self, kid: &Kid) -> bool {
        self.keys
            .get(kid)
            .is_some_and(|k| !k.sibkey && k.status == KeyStatus::Active)
    }
    pub fn device_of(&self, kid: &Kid) -> Option<&Device> {
        self.devices.get(self.kid_to_device.get(kid)?)
    }
    /// The encryption subkey of a device, if any (active or revoked).
    pub fn device_enc_kid(&self, device_id: &str) -> Option<&Kid> {
        self.kid_to_device
            .iter()
            .filter(|(k, d)| {
                d.as_str() == device_id && self.keys.get(*k).is_some_and(|i| !i.sibkey)
            })
            .map(|(k, _)| k)
            .next()
    }
    /// All NaCl encryption subkeys ever delegated in the current subchain (allowed PUK box senders).
    pub fn all_enc_subkeys(&self) -> impl Iterator<Item = &Kid> {
        self.keys
            .values()
            .filter(|k| !k.sibkey && k.kid.is_nacl())
            .map(|k| &k.kid)
    }
    pub fn latest_puk(&self) -> Option<&PukPublic> {
        self.puks.values().next_back()
    }
}

// ---------------------------------------------------------------------------------------------
// Fetching

/// Basics and key bundles from `user/lookup`.
#[derive(Clone, Debug)]
pub struct Lookup {
    pub uid: String,
    pub username: String,
    /// KIDs of `public_keys.all_bundles` (NaCl KIDs as served, PGP KIDs computed by us).
    pub bundles: HashSet<Kid>,
    /// The PGP key bundles (every served version), for PGP-signed links.
    pub pgp: Vec<PgpKey>,
}

pub enum UserRef<'a> {
    Name(&'a str),
    Uid(&'a str),
    /// A uid, also of a deleted account (Go's `load_deleted`), to verify what a former
    /// teammate signed. Without it the server answers a deleted account with no user at all.
    /// A deleted account has no current keys, so it never receives a key box.
    UidOrDeleted(&'a str),
}

pub async fn lookup(api: &Api, who: UserRef<'_>) -> Result<Lookup> {
    let (k, v) = match who {
        UserRef::Name(n) => ("username", n),
        UserRef::Uid(u) | UserRef::UidOrDeleted(u) => ("uid", u),
    };
    let mut args = vec![(k, v), ("fields", "basics,public_keys")];
    if let UserRef::UidOrDeleted(_) = who {
        args.push(("load_deleted", "1"));
    }
    let r = api
        .get_json(
            "user/lookup",
            &args,
            Auth::None,
            &[SC_OK, SC_NOT_FOUND, SC_DELETED],
        )
        .await?;
    lookup_status(&r)?;
    let them = &r["them"];
    let them = if them.is_array() { &them[0] } else { them };
    let uid = them["id"]
        .as_str()
        .ok_or_else(|| decode_err("user/lookup: no id"))?
        .to_string();
    let username = them["basics"]["username"]
        .as_str()
        .ok_or_else(|| decode_err("user/lookup: no username"))?;
    if let UserRef::Uid(u) | UserRef::UidOrDeleted(u) = who
        && u != uid
    {
        return Err(chain_err(format!(
            "user/lookup returned uid {uid}, asked for {u}"
        )));
    }
    if let UserRef::Name(n) = who
        && !n.eq_ignore_ascii_case(username)
    {
        return Err(chain_err(format!(
            "user/lookup returned {username}, asked for {n}"
        )));
    }
    // Server-chosen uid for a name is only trustworthy because uids are derived from names for
    // modern accounts; check that when it applies (uid = sha256(lowercase name)[:15] || 0x19).
    if uid.ends_with("19") && uid_from_username(username) != uid {
        return Err(chain_err(format!(
            "uid {uid} does not match username {username}"
        )));
    }
    let mut bundles = HashSet::new();
    let mut armored = Vec::new();
    for b in them["public_keys"]["all_bundles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
    {
        if b.contains("BEGIN PGP") {
            armored.push(b.to_string());
        } else if let Ok(k) = Kid::from_hex(b) {
            bundles.insert(k);
        }
    }
    // Unparseable PGP bundles are skipped: links needing them then fail to verify. Parsing
    // checks subkey signatures (RSA): on the bounded blocking workers.
    let pgp: Vec<PgpKey> = if armored.is_empty() {
        Vec::new()
    } else {
        crate::pgp::blocking(move || {
            armored
                .iter()
                .filter_map(|b| PgpKey::parse(b).ok())
                .collect()
        })
        .await?
    };
    bundles.extend(pgp.iter().map(|k| k.kid.clone()));
    Ok(Lookup {
        uid,
        username: username.to_string(),
        bundles,
        pgp,
    })
}

fn lookup_status(reply: &Json) -> Result<()> {
    match reply["status"]["code"].as_i64() {
        Some(SC_OK) => Ok(()),
        Some(SC_NOT_FOUND | SC_DELETED) => Err(Error::AccountUnavailable),
        _ => Err(decode_err("user/lookup: unexpected status")),
    }
}

/// A Keybase user search hit (`user/user_search`, as the official "new chat" screen's Keybase
/// tab). Server data, unverified: only for display and picking a username, which is verified
/// when used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub username: String,
    pub uid: String,
    pub full_name: Option<String>,
}

/// Search Keybase users by name (`KeybaseAPISearchProvider.MakeSearchRequest` with service
/// `keybase`; no social-service or contact searches).
pub async fn search(api: &Api, query: &str, max: usize) -> Result<Vec<SearchHit>> {
    let query = query.trim();
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let max = max.clamp(1, 100).to_string();
    let args = [
        ("q", query),
        ("num_wanted", max.as_str()),
        ("service", ""),
        ("include_services_summary", "0"),
    ];
    let r = api
        .get_json("user/user_search", &args, Auth::Optional, &[SC_OK])
        .await?;
    Ok(parse_search(&r))
}

fn parse_search(r: &Json) -> Vec<SearchHit> {
    let valid = |n: &str| {
        !n.is_empty() && n.len() <= 16 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    r["list"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let k = &e["keybase"];
            let username = k["username"].as_str().filter(|n| valid(n))?;
            let uid = k["uid"].as_str().filter(|u| u.len() == 32)?;
            Some(SearchHit {
                username: username.to_lowercase(),
                uid: uid.to_string(),
                full_name: k["full_name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
            })
        })
        .collect()
}

/// `UsernameToUID`: modern uids are `sha256(lowercase(name))[0..15] || 0x19`.
pub fn uid_from_username(name: &str) -> String {
    let h = sha256(name.to_lowercase().as_bytes());
    format!("{}19", hex::encode(&h[..15]))
}

/// All links from seqno 1 (`sig/get`, unstubbed).
pub async fn fetch_sigs(api: &Api, uid: &str) -> Result<Vec<Json>> {
    let args = [
        ("uid", uid),
        ("low", "0"),
        ("read_deleted", "0"),
        ("c3", "1"),
    ];
    let r = api
        .get_json("sig/get", &args, Auth::Optional, &[SC_OK])
        .await?;
    Ok(r["sigs"].as_array().cloned().unwrap_or_default())
}

/// Where verified users come from when loading teams (a cache, or [`Direct`]).
pub trait UserSource: Sync {
    fn user(&self, uid: &str) -> impl std::future::Future<Output = Result<User>> + Send;
}

/// Load every user from the server, applying TOFU eldest pins (uid -> eldest KID hex).
pub struct Direct<'a> {
    pub api: &'a Api,
    pub merkle: &'a Merkle,
    pub pins: &'a BTreeMap<String, String>,
}

impl UserSource for Direct<'_> {
    async fn user(&self, uid: &str) -> Result<User> {
        let pin = self.pins.get(uid).map(|k| Kid::from_hex(k)).transpose()?;
        load_user(self.api, self.merkle, UserRef::Uid(uid), pin.as_ref()).await
    }
}

/// Look up and verify a user, anchored in the Merkle tree. `pinned_eldest` is the TOFU-pinned
/// eldest KID, if any. As in Go, the leaf is fetched before the chain.
pub async fn load_user(
    api: &Api,
    merkle: &Merkle,
    who: UserRef<'_>,
    pinned_eldest: Option<&Kid>,
) -> Result<User> {
    let lk = lookup(api, who).await?;
    let leaf = merkle.lookup_user(api, &lk.uid).await?;
    let sigs = fetch_sigs(api, &lk.uid).await?;
    verify_anchored_async(&lk, &sigs, pinned_eldest, &leaf).await
}

/// [`verify_anchored`], on a bounded blocking worker when the chain may hold PGP-signed links
/// (their verification is expensive).
pub async fn verify_anchored_async(
    lk: &Lookup,
    raw_links: &[Json],
    pinned_eldest: Option<&Kid>,
    leaf: &UserLeaf,
) -> Result<User> {
    if lk.pgp.is_empty() {
        return verify_anchored(lk, raw_links, pinned_eldest, leaf);
    }
    let (lk, raw, pin, leaf) = (
        lk.clone(),
        raw_links.to_vec(),
        pinned_eldest.cloned(),
        leaf.clone(),
    );
    crate::pgp::blocking(move || verify_anchored(&lk, &raw, pin.as_ref(), &leaf)).await?
}

fn merkle_err(m: impl std::fmt::Display) -> Error {
    Error::Merkle(m.to_string())
}

/// Verify a chain against the user's Merkle leaf (docs/protocol/merkle.md §4.1):
/// - the uid and username are the leaf's (`MatchUser`);
/// - the chain reaches the leaf's tail, and links after it (not anchored yet) are dropped;
/// - the replayed tail is the leaf's (seqno and link id), so nothing is hidden or forked;
/// - the eldest KID is the leaf's; a leaf without one means a reset account (no keys);
/// - the current subchain starts after the last reset in the verified reset chain.
pub fn verify_anchored(
    lk: &Lookup,
    raw_links: &[Json],
    pinned_eldest: Option<&Kid>,
    leaf: &UserLeaf,
) -> Result<User> {
    if leaf.uid != lk.uid || !leaf.username.eq_ignore_ascii_case(&lk.username) {
        return Err(merkle_err(format!(
            "Merkle leaf is for {} ({}), not {} ({})",
            leaf.username, leaf.uid, lk.username, lk.uid
        )));
    }
    let n = leaf.tail.map_or(0, |t| t.seqno) as usize;
    if raw_links.len() < n {
        return Err(merkle_err(format!(
            "server withholds links of {}: {} served, the Merkle tree has {n}",
            lk.username,
            raw_links.len()
        )));
    }
    let raw_links = &raw_links[..n];
    let tail = leaf.tail.map(|t| (t.seqno, t.link_id));
    if leaf.eldest.is_none() || leaf.resets.last().is_some_and(|r| r.delete) {
        // Reset (or deleted) with no new eldest link: no current subchain and no keys
        // (`cropToRightmostSubchain` with the leaf's eldest). Old links are only chained.
        let (mut user, links) = chain_links(&lk.uid, &lk.username, raw_links)?;
        user.past = past_incarnations(&lk.uid, &lk.username, raw_links, &links, &lk.bundles, &lk.pgp, None);
        set_reset_times(&mut user, &leaf.resets);
        if user.tail != tail {
            return Err(merkle_err(format!(
                "chain tail of {} is not the Merkle leaf's",
                lk.username
            )));
        }
        return Ok(user);
    }
    let mut user = verify_chain_with_pgp(
        &lk.uid,
        &lk.username,
        raw_links,
        &lk.bundles,
        &lk.pgp,
        pinned_eldest,
    )?;
    set_reset_times(&mut user, &leaf.resets);
    if user.tail != tail {
        return Err(merkle_err(format!(
            "chain tail of {} is not the Merkle leaf's",
            lk.username
        )));
    }
    if user.eldest != leaf.eldest {
        return Err(merkle_err(format!(
            "eldest key of {} is not the Merkle leaf's",
            lk.username
        )));
    }
    if pinned_eldest.is_some_and(|p| user.eldest.as_ref() != Some(p)) && leaf.resets.is_empty() {
        return Err(Error::PinMismatch(format!(
            "eldest key of {} changed without a reset in the Merkle tree",
            lk.username
        )));
    }
    if let Some(r) = leaf.resets.last()
        && user.subchain_start <= r.public_seqno
    {
        return Err(merkle_err(format!(
            "current subchain of {} predates its reset #{}",
            lk.username, r.reset_seqno
        )));
    }
    Ok(user)
}

/// Date each past incarnation's end: the first reset at or after its last link.
fn set_reset_times(user: &mut User, resets: &[crate::merkle::Reset]) {
    user.resets = resets.len() as u64;
    for p in &mut user.past {
        let last = p.tail.map_or(0, |(s, _)| s);
        let end = resets.iter().find(|r| r.public_seqno >= last);
        p.reset_ctime = end.map(|r| r.ctime);
        p.reset_merkle_seqno = end.map(|r| r.merkle_seqno).filter(|&s| s > 0);
    }
}

/// Check that a freshly loaded (Merkle-anchored) user may receive a key box for user version
/// `uv` (`uid%eldest_seqno`), and return the per-user key to box for (`memberFromUPAK`,
/// `teams/member_set.go:216-231`): the account must not be reset since `uv`, and must have a PUK.
pub fn box_recipient<'a>(u: &'a User, uv: &str) -> Result<&'a PukPublic> {
    box_recipient_unless_reset(u, uv)?.ok_or_else(|| {
        chain_err(format!(
            "{} was reset since {uv}; not boxing keys for them",
            u.username
        ))
    })
}

/// Whether the verified, Merkle-anchored load `u` shows that incarnation `uv`
/// (`uid%eldest_seqno`) was reset away: the account has a later subchain, or was reset with
/// no links since (the leaf has no eldest key) after `uv`'s start. Go's `memberFromUPAK`
/// (`AccountResetError`) compares only the eldest seqno.
pub fn reset_away(u: &User, uv: &str) -> bool {
    let Some((uid, seqno)) = uv.split_once('%') else {
        return false;
    };
    let Ok(seqno) = seqno.parse::<u64>() else {
        return false;
    };
    if uid != u.uid || seqno == 0 {
        return false;
    }
    match &u.eldest {
        Some(_) => seqno < u.subchain_start,
        None => u.tail.as_ref().is_some_and(|(t, _)| seqno <= *t),
    }
}

/// [`box_recipient`], except that a verified reset of `uv` gives `None`: rotations and
/// membership changes leave such members out (Go's `AddRemainingRecipients` and
/// `loadGroup` skip `AccountResetError`). Anything else that is not the current
/// incarnation's usable key fails.
pub fn box_recipient_unless_reset<'a>(u: &'a User, uv: &str) -> Result<Option<&'a PukPublic>> {
    if reset_away(u, uv) {
        return Ok(None);
    }
    if u.eldest.is_none() || format!("{}%{}", u.uid, u.subchain_start) != uv {
        return Err(chain_err(format!(
            "{}'s account does not match {uv}; not boxing keys for them",
            u.username
        )));
    }
    let p = u
        .latest_puk()
        .ok_or_else(|| chain_err(format!("{} has no per-user key", u.username)))?;
    if p.seqno < u.subchain_start || p.enc_kid.nacl_public(crate::crypto::KID_TYPE_DH).is_none() {
        return Err(chain_err(format!("bad per-user key for {}", u.username)));
    }
    Ok(Some(p))
}

// ---------------------------------------------------------------------------------------------
// Link parsing

#[derive(Debug)]
struct Link {
    seqno: u64,
    prev: Option<LinkId>,
    id: LinkId,
    sig_version: i64,
    /// `None` for stubbed links.
    body: Option<Body>,
    /// v2 outer link type (for stubbed links, the only type information).
    outer_type: Option<i64>,
    ignore_if_unsupported: bool,
}

#[derive(Debug)]
struct Body {
    json: Json,
    typ: String,
    kid: Kid,
    eldest: Kid,
    ctime: i64,
    sig: LinkSig,
    /// SigID bases this link may be referenced by in `revoke.sig_ids`.
    sig_ids: Vec<[u8; 32]>,
}

#[derive(Debug)]
enum LinkSig {
    /// Ed25519 signature and the signed bytes.
    Nacl([u8; 64], Vec<u8>),
    /// An armored PGP message whose literal data must be the payload.
    Pgp(String, Vec<u8>),
}

/// An unstubbed link of a verified chain, for the identity table (identify.md §2).
#[derive(Clone, Debug)]
pub struct LinkView {
    pub seqno: u64,
    pub id: LinkId,
    pub prev: Option<LinkId>,
    pub sig_version: i64,
    /// The inner payload.
    pub json: Json,
    pub typ: String,
    pub ctime: i64,
    /// Candidate signature bodies (the NaCl packet as Go encodes it, then the pre-1.0.16
    /// encoding without the hash field; or the dearmored PGP message) and their SigID bases.
    pub sig_bodies: Vec<(Vec<u8>, [u8; 32])>,
}

/// Parse the links of a chain that [`verify_anchored`]/[`verify_chain`] already accepted, from
/// seqno `from` on (stubbed links are skipped).
pub fn link_views(
    uid: &str,
    username: &str,
    raw_links: &[Json],
    from: u64,
) -> Result<Vec<LinkView>> {
    let start = (from.max(1) - 1) as usize;
    let mut out = Vec::new();
    for raw in raw_links.iter().skip(start) {
        let l = parse_link(raw, uid, username)?;
        let Some(b) = l.body else { continue };
        let sig_bodies = match &b.sig {
            LinkSig::Nacl(sig, msg) => {
                let si = NaclSigInfo::new(b.kid.clone(), msg.clone(), *sig, 0, None);
                [true, false]
                    .into_iter()
                    .map(|h| {
                        let p = si.to_packet_with(h);
                        let id = sha256(&p);
                        (p, id)
                    })
                    .collect()
            }
            LinkSig::Pgp(armored, _) => {
                let body = crate::pgp::dearmor(armored)?;
                let id = sha256(&body);
                vec![(body, id)]
            }
        };
        out.push(LinkView {
            seqno: l.seqno,
            id: l.id,
            prev: l.prev,
            sig_version: l.sig_version,
            json: b.json,
            typ: b.typ,
            ctime: b.ctime,
            sig_bodies,
        });
    }
    Ok(out)
}

pub(crate) fn jstr<'a>(j: &'a Json, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(j, |j, k| j.get(k))?.as_str()
}

fn hex32(s: &str) -> Result<LinkId> {
    hex::decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| chain_err(format!("bad link id {s:?}")))
}

/// Outer v2 link types (`libkb/chain_link_v2.go`).
fn v2_type(typ: &str, has_revoke: bool) -> Option<i64> {
    Some(match typ {
        "eldest" => 1,
        "web_service_binding" if has_revoke => 9,
        "web_service_binding" => 2,
        "track" => 3,
        "untrack" => 4,
        "revoke" => 5,
        "cryptocurrency" if has_revoke => 10,
        "cryptocurrency" => 6,
        "announcement" => 7,
        "device" => 8,
        "sibkey" => 11,
        "subkey" => 12,
        "pgp_update" => 13,
        "per_user_key" => 14,
        "wallet.stellar" => 15,
        "wot.vouch" if has_revoke => 17,
        "wot.vouch" => 16,
        "wot.react" => 18,
        _ => return None,
    })
}

/// User link types this client understands (`IsSupportedUserType`).
fn supported_v2_type(t: i64) -> bool {
    matches!(t, 0..=15 | 17)
}

/// Stubbing is allowed for track/untrack/announcement and for unsupported types (`AllowStubbing`).
fn stub_allowed(t: i64) -> bool {
    !supported_v2_type(t) || matches!(t, 3 | 4 | 7)
}

fn has_revocations(j: &Json) -> bool {
    let r = &j["body"]["revoke"];
    !r["sig_id"].is_null()
        || !r["sig_ids"][0].is_null()
        || !r["kid"].is_null()
        || !r["kids"][0].is_null()
}

/// SigID bases a link may be referenced by. Go clients <= 1.0.16 hashed the packet without its hash
/// field (`sigid/sigid.go`, with a prefix table for exactly 1.0.16). Rather than reproduce Go's
/// version parsing and table, register both forms for every link: an extra id can only make a
/// revocation apply, never hide one.
fn sig_id_bases(kid: &Kid, payload: &[u8], sig: [u8; 64]) -> Vec<[u8; 32]> {
    let si = NaclSigInfo::new(kid.clone(), payload.to_vec(), sig, 0, None);
    vec![si.sig_id_base(true), si.sig_id_base(false)]
}

fn parse_link(raw: &Json, uid: &str, username: &str) -> Result<Link> {
    if let Some(s2) = raw
        .get("s2")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    {
        let bytes = b64_decode(s2)?;
        let v = msgpack::decode(&bytes)?;
        let a = v
            .as_array()
            .ok_or_else(|| chain_err("stubbed link is not an array"))?;
        let field = |i: usize| a.get(i).filter(|x| !x.is_nil());
        let prev = field(2).map(msgpack::as_array::<32>).transpose()?;
        return Ok(Link {
            seqno: field(1)
                .and_then(|x| x.as_u64())
                .ok_or_else(|| chain_err("stub without seqno"))?,
            prev,
            id: sha256(&bytes),
            sig_version: 2,
            body: None,
            outer_type: field(4).and_then(|x| x.as_i64()),
            ignore_if_unsupported: field(6).and_then(|x| x.as_bool()).unwrap_or(false),
        });
    }
    let sig_version = raw["sig_version"]
        .as_i64()
        .filter(|v| *v != 0)
        .ok_or_else(|| chain_err("no sig_version"))?;
    let payload = raw["payload_json"]
        .as_str()
        .ok_or_else(|| chain_err("no payload_json"))?
        .as_bytes()
        .to_vec();
    if payload.first() != Some(&b'{') {
        return Err(chain_err("payload is not a JSON object"));
    }
    let j: Json = serde_json::from_slice(&payload)?;
    let seqno = j["seqno"]
        .as_u64()
        .ok_or_else(|| chain_err("payload without seqno"))?;
    let prev = match &j["prev"] {
        Json::Null => None,
        Json::String(s) => Some(hex32(s)?),
        _ => return Err(chain_err("bad prev")),
    };
    let typ = jstr(&j, &["body", "type"])
        .ok_or_else(|| chain_err("no body.type"))?
        .to_string();
    // The signing KID: the payload's, else the server's (old PGP-signed links have only a
    // fingerprint); both must agree when present (`unpackPayloadJSON`).
    let payload_kid = jstr(&j, &["body", "key", "kid"])
        .map(Kid::from_hex)
        .transpose()?;
    let server_kid = raw["kid"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(Kid::from_hex)
        .transpose()?;
    let kid = match (payload_kid, server_kid) {
        (Some(p), Some(s)) if p != s => {
            return Err(chain_err(format!(
                "seqno {seqno}: payload KID {p} does not match server KID {s}"
            )));
        }
        (Some(k), _) | (None, Some(k)) => k,
        (None, None) => return Err(chain_err(format!("seqno {seqno}: no signing KID"))),
    };
    let eldest = match jstr(&j, &["body", "key", "eldest_kid"]) {
        Some(e) => Kid::from_hex(e)?,
        None => kid.clone(),
    };
    let ctime = j["ctime"].as_i64().ok_or_else(|| chain_err("no ctime"))?;
    if j["expire_in"].as_i64().is_none() {
        return Err(chain_err("no expire_in"));
    }
    if j["body"]["version"].as_i64() != Some(sig_version) {
        return Err(chain_err(format!(
            "seqno {seqno}: body.version does not match sig_version {sig_version}"
        )));
    }
    // CheckNameAndID
    if jstr(&j, &["body", "key", "uid"]) != Some(uid) {
        return Err(chain_err(format!("seqno {seqno}: wrong uid")));
    }
    if !jstr(&j, &["body", "key", "username"]).is_some_and(|u| u.eq_ignore_ascii_case(username)) {
        return Err(chain_err(format!("seqno {seqno}: wrong username")));
    }
    let pgp = raw["sig"].as_str().is_some_and(|s| s.contains("BEGIN PGP"));
    let ignore = j["ignore_if_unsupported"].as_bool().unwrap_or(false);

    let (id, sig, sig_ids, outer_type) = match (sig_version, pgp) {
        (1, true) => {
            let armored = raw["sig"].as_str().unwrap_or_default();
            let body = crate::pgp::dearmor(armored)?;
            (
                sha256(&payload),
                LinkSig::Pgp(armored.to_string(), payload.clone()),
                vec![sha256(&body)],
                None,
            )
        }
        (1, false) => {
            let sig = b64_decode(raw["si1"].as_str().ok_or_else(|| chain_err("no si1"))?)?;
            let sig: [u8; 64] = sig
                .try_into()
                .map_err(|_| chain_err("si1 is not 64 bytes"))?;
            let ids = sig_id_bases(&kid, &payload, sig);
            (
                sha256(&payload),
                LinkSig::Nacl(sig, payload.clone()),
                ids,
                None,
            )
        }
        (2, false) => {
            let (sig, outer, t) =
                reconstruct_outer_v2(raw, &j, seqno, prev, &payload, &typ, ignore)?;
            let ids = sig_id_bases(&kid, &outer, sig);
            (sha256(&outer), LinkSig::Nacl(sig, outer), ids, Some(t))
        }
        _ => {
            return Err(chain_err(format!(
                "seqno {seqno}: unsupported link (version {sig_version}, pgp {pgp})"
            )));
        }
    };
    Ok(Link {
        seqno,
        prev,
        id,
        sig_version,
        body: Some(Body {
            json: j,
            typ,
            kid,
            eldest,
            ctime,
            sig,
            sig_ids,
        }),
        outer_type,
        ignore_if_unsupported: ignore,
    })
}

/// Rebuild the signed outer link of a v2 link from `si2` and the inner payload, and check its fields.
/// Returns (signature, outer bytes, outer type).
fn reconstruct_outer_v2(
    raw: &Json,
    j: &Json,
    seqno: u64,
    prev: Option<LinkId>,
    payload: &[u8],
    typ: &str,
    ignore: bool,
) -> Result<([u8; 64], Vec<u8>, i64)> {
    use msgpack::Value as V;
    let si2 = b64_decode(raw["si2"].as_str().ok_or_else(|| chain_err("no si2"))?)?;
    let v = msgpack::decode(&si2)?;
    let a = v
        .as_array()
        .filter(|a| a.len() >= 3)
        .ok_or_else(|| chain_err("si2 is not [sig, outer, n]"))?;
    let sig: [u8; 64] = msgpack::as_array(&a[0])?;
    let ol = a[1]
        .as_array()
        .ok_or_else(|| chain_err("si2 outer is not an array"))?;
    let num_fields = a[2].as_u64().unwrap_or(0) as usize;
    let field = |i: usize| ol.get(i).filter(|x| !x.is_nil());
    if field(0).and_then(V::as_i64) != Some(2) {
        return Err(chain_err(format!("seqno {seqno}: outer version is not 2")));
    }
    let outer_type = field(4).and_then(V::as_i64).unwrap_or(0);
    let mut seqtype = field(5).and_then(V::as_i64).unwrap_or(0);
    if seqtype == 0 {
        seqtype = 1; // fixupSeqType: PUBLIC
    }
    let outer_ignore = field(6).and_then(V::as_bool).unwrap_or(false);
    let hs_seqno = field(7).cloned();
    let hs_hash = field(8).cloned();

    let mut fields = vec![
        V::from(2),
        V::from(seqno),
        prev.map_or(V::Nil, |p| msgpack::bin(p.to_vec())),
        msgpack::bin(sha256(payload).to_vec()),
        V::from(outer_type),
        V::from(seqtype),
        V::from(outer_ignore),
        hs_seqno.clone().unwrap_or(V::Nil),
        hs_hash.clone().unwrap_or(V::Nil),
    ];
    if !matches!(num_fields, 5 | 6 | 7 | 9) {
        return Err(chain_err(format!(
            "seqno {seqno}: bad outer field count {num_fields}"
        )));
    }
    fields.truncate(num_fields);
    let outer = msgpack::encode(&V::Array(fields));

    // AssertFields: type (unless unsupported+ignorable), ignore flag, high skip.
    let expected = v2_type(typ, has_revocations(j));
    if expected.is_none() && has_revocations(j) {
        // An ignorable unknown link could be delivered stubbed, so it must not change key state.
        return Err(chain_err(format!(
            "seqno {seqno}: unknown link type {typ:?} with revocations"
        )));
    }
    let inner_seqtype = j["seq_type"].as_i64().unwrap_or(1);
    if inner_seqtype != seqtype {
        return Err(chain_err(format!(
            "seqno {seqno}: seq_type {inner_seqtype} != outer {seqtype}"
        )));
    }
    if expected.is_none() && !ignore {
        return Err(chain_err(format!(
            "seqno {seqno}: unknown link type {typ:?}"
        )));
    }
    if expected.is_some_and(|e| stub_allowed(e) && has_revocations(j)) {
        return Err(chain_err(format!(
            "seqno {seqno}: {typ} link cannot carry revocations"
        )));
    }
    if (expected.is_some() || !ignore) && Some(outer_type) != expected {
        return Err(chain_err(format!(
            "seqno {seqno}: outer type {outer_type} does not match {typ}"
        )));
    }
    if outer_ignore != ignore {
        return Err(chain_err(format!(
            "seqno {seqno}: ignore_if_unsupported mismatch"
        )));
    }
    let inner_hs = &j["high_skip"];
    match (inner_hs.is_null(), &hs_seqno) {
        (true, None) if hs_hash.is_none() => {}
        (false, Some(s)) => {
            let hash_ok = match (&inner_hs["hash"], &hs_hash) {
                (Json::Null, None) => true,
                (Json::String(h), Some(o)) => msgpack::as_bytes(o).ok() == hex::decode(h).ok(),
                _ => false,
            };
            if inner_hs["seqno"].as_u64() != s.as_u64() || !hash_ok {
                return Err(chain_err(format!("seqno {seqno}: high_skip mismatch")));
            }
        }
        _ => return Err(chain_err(format!("seqno {seqno}: high_skip mismatch"))),
    }
    Ok((sig, outer, outer_type))
}

// ---------------------------------------------------------------------------------------------
// Replay

/// Parse links and check the chain-level structure (`VerifyChain`): seqnos 1..=n, prev hashes.
/// Returns a user with only the tail and link ids filled in.
fn chain_links(uid: &str, username: &str, raw_links: &[Json]) -> Result<(User, Vec<Link>)> {
    let mut user = User {
        uid: uid.into(),
        username: username.into(),
        ..Default::default()
    };
    let links = raw_links
        .iter()
        .map(|l| parse_link(l, uid, username))
        .collect::<Result<Vec<_>>>()?;
    let Some(last) = links.last() else {
        return Ok((user, links));
    };
    if links[0].seqno != 1 {
        return Err(chain_err("chain does not start at seqno 1"));
    }
    for w in links.windows(2) {
        if w[1].seqno != w[0].seqno + 1 {
            return Err(chain_err(format!("seqno gap at {}", w[1].seqno)));
        }
        if w[1].prev != Some(w[0].id) {
            return Err(chain_err(format!(
                "prev hash mismatch at seqno {}",
                w[1].seqno
            )));
        }
    }
    if links[0].prev.is_some() {
        return Err(chain_err("first link has a prev"));
    }
    user.tail = Some((last.seqno, last.id));
    user.link_ids = links.iter().map(|l| l.id).collect();
    Ok((user, links))
}

/// Verify a full chain (as returned by `sig/get` from seqno 1) and compute the current key state.
/// `bundles` are the user's KIDs from `user/lookup`; every delegated key must be among them.
pub fn verify_chain(
    uid: &str,
    username: &str,
    raw_links: &[Json],
    bundles: &HashSet<Kid>,
    pinned_eldest: Option<&Kid>,
) -> Result<User> {
    verify_chain_with_pgp(uid, username, raw_links, bundles, &[], pinned_eldest)
}

fn pgp_keys_for<'a>(pgp: &'a [PgpKey], kid: &Kid) -> Vec<&'a PgpKey> {
    pgp.iter().filter(|k| &k.kid == kid).collect()
}

/// [`verify_chain`] with the user's PGP key bundles, for chains with PGP-signed links.
pub fn verify_chain_with_pgp(
    uid: &str,
    username: &str,
    raw_links: &[Json],
    bundles: &HashSet<Kid>,
    pgp: &[PgpKey],
    pinned_eldest: Option<&Kid>,
) -> Result<User> {
    let (mut user, links) = replay_current(uid, username, raw_links, bundles, pgp)?;
    let current = (user.subchain_start > 0).then_some(user.subchain_start);
    user.past = past_incarnations(uid, username, raw_links, &links, bundles, pgp, current);
    if let (Some(pin), Some(eldest)) = (pinned_eldest, &user.eldest)
        && pin != eldest
        && !user.past.iter().any(|p| p.eldest.as_ref() == Some(pin))
    {
        // A substituted identity: never accepted silently. (An account reset keeps the pinned
        // eldest key as the eldest of an earlier subchain of the same chain.)
        return Err(Error::PinMismatch(format!(
            "eldest key of {username} changed from pinned {pin} to {eldest}"
        )));
    }
    Ok(user)
}

/// Index of the first link of each subchain (`cropToRightmostSubchain`'s rule): an `eldest`
/// link, or between two v1 links a change of the eldest KID.
fn subchain_starts(links: &[Link]) -> Vec<usize> {
    let mut starts = vec![0];
    starts.extend((1..links.len()).filter(|&i| {
        let (cur, prev) = (&links[i], &links[i - 1]);
        let is_eldest = cur
            .body
            .as_ref()
            .map_or(cur.outer_type == Some(1), |b| b.typ == "eldest");
        let both_v1 = cur.sig_version == 1 && prev.sig_version == 1;
        is_eldest
            || (both_v1
                && matches!((&cur.body, &prev.body), (Some(c), Some(p)) if c.eldest != p.eldest))
    }));
    starts
}

/// Replay every subchain before the current one (starting at seqno `current`; all of them if
/// there is no current subchain) on its own, as Go keeps past incarnations.
fn past_incarnations(
    uid: &str,
    username: &str,
    raw_links: &[Json],
    links: &[Link],
    bundles: &HashSet<Kid>,
    pgp: &[PgpKey],
    current: Option<u64>,
) -> Vec<User> {
    let mut ends: Vec<usize> = subchain_starts(links).into_iter().skip(1).collect();
    match current {
        Some(seqno) => ends.retain(|&e| (e as u64) < seqno),
        None if !links.is_empty() => ends.push(links.len()),
        None => {}
    }
    ends.into_iter()
        .filter_map(|end| {
            replay_current(uid, username, &raw_links[..end], bundles, pgp)
                .ok()
                .map(|(u, _)| u)
                .filter(|u| u.eldest.is_some())
        })
        .collect()
}

/// [`verify_chain`] without the past incarnations: the rightmost subchain of `raw_links`.
fn replay_current(
    uid: &str,
    username: &str,
    raw_links: &[Json],
    bundles: &HashSet<Kid>,
    pgp: &[PgpKey],
) -> Result<(User, Vec<Link>)> {
    let (mut user, links) = chain_links(uid, username, raw_links)?;
    let Some(last) = links.last() else {
        return Ok((user, links));
    };

    // Current subchain (cropToRightmostSubchain).
    let last_body = last
        .body
        .as_ref()
        .ok_or_else(|| chain_err("last link is stubbed"))?;
    let eldest = &last_body.eldest;
    let start = subchain_starts(&links).last().copied().unwrap_or(0);
    let sub = &links[start..];
    user.subchain_start = sub[0].seqno;

    let first = sub[0]
        .body
        .as_ref()
        .ok_or_else(|| chain_err("first link of the subchain is stubbed"))?;
    if &first.kid != eldest {
        return Err(chain_err(format!(
            "subchain starts with {} not the eldest key {eldest}",
            first.kid
        )));
    }
    if !bundles.contains(&first.kid) {
        return Err(chain_err(format!(
            "eldest key {} not in the user's key bundles",
            first.kid
        )));
    }
    user.eldest = Some(eldest.clone());
    // InsertEldestLink: active sibkey, not in the delegation map (revoking the link's sig doesn't revoke it).
    user.keys.insert(
        first.kid.clone(),
        KeyInfo {
            kid: first.kid.clone(),
            sibkey: true,
            status: KeyStatus::Active,
            parent: None,
            delegated_ctime: first.ctime,
            revoked_at: None,
        },
    );
    let mut delegations: HashMap<[u8; 32], Kid> = HashMap::new();

    for (i, link) in sub.iter().enumerate() {
        let Some(b) = &link.body else {
            let t = link.outer_type.unwrap_or(0);
            if !stub_allowed(t) {
                return Err(chain_err(format!(
                    "seqno {}: link type {t} must not be stubbed",
                    link.seqno
                )));
            }
            if !supported_v2_type(t) && !link.ignore_if_unsupported {
                return Err(chain_err(format!(
                    "seqno {}: stubbed unsupported link",
                    link.seqno
                )));
            }
            continue;
        };
        let j = &b.json;
        let is_last = i == sub.len() - 1;
        let revokes = has_revocations(j);
        let key_link = matches!(
            b.typ.as_str(),
            "eldest" | "sibkey" | "subkey" | "pgp_update" | "per_user_key"
        );
        if v2_type(&b.typ, revokes).is_none()
            && !link.ignore_if_unsupported
            && link.sig_version >= 2
        {
            return Err(chain_err(format!(
                "seqno {}: unsupported link type {}",
                link.seqno, b.typ
            )));
        }

        // Signature by an active sibkey. PGP signatures are checked where Go checks them
        // (`verifySubchain`): key changes, revocations, the last link.
        let must_verify_pgp = key_link || revokes || is_last;
        if (matches!(b.sig, LinkSig::Nacl(..)) || must_verify_pgp) && !user.is_active_sibkey(&b.kid)
        {
            return Err(chain_err(format!(
                "seqno {}: signer {} is not an active sibkey",
                link.seqno, b.kid
            )));
        }
        match &b.sig {
            LinkSig::Nacl(sig, msg) => {
                b.kid
                    .verify(msg, sig)
                    .map_err(|e| chain_err(format!("seqno {}: {e}", link.seqno)))?;
            }
            LinkSig::Pgp(armored, payload) if must_verify_pgp => {
                let keys = pgp_keys_for(pgp, &b.kid);
                if let Some(fp) = jstr(j, &["body", "key", "fingerprint"])
                    && !keys.iter().any(|k| k.fingerprint.eq_ignore_ascii_case(fp))
                {
                    return Err(chain_err(format!(
                        "seqno {}: no PGP key with fingerprint {fp} for {}",
                        link.seqno, b.kid
                    )));
                }
                let data = crate::pgp::verify(armored, &keys, payload.len())
                    .map_err(|e| chain_err(format!("seqno {}: {e}", link.seqno)))?;
                if &data != payload {
                    return Err(chain_err(format!(
                        "seqno {}: PGP-signed data is not the payload",
                        link.seqno
                    )));
                }
            }
            LinkSig::Pgp(..) => {}
        }

        // Delegations.
        let delegated = match b.typ.as_str() {
            "eldest" => Some((b.kid.clone(), true, None)),
            "sibkey" => Some((kid_at(j, "sibkey", "kid")?, true, None)),
            "subkey" => Some((
                kid_at(j, "subkey", "kid")?,
                false,
                Some(kid_at(j, "subkey", "parent_kid")?),
            )),
            _ => None,
        };
        if let Some((kid, sibkey, parent)) = delegated {
            if !bundles.contains(&kid) {
                return Err(chain_err(format!(
                    "seqno {}: delegated key {kid} not in key bundles",
                    link.seqno
                )));
            }
            if b.typ == "sibkey" {
                let rs = jstr(j, &["body", "sibkey", "reverse_sig"])
                    .ok_or_else(|| chain_err("sibkey without reverse_sig"))?;
                verify_reverse_sig_any(j, &["sibkey"], rs, &kid, pgp)
                    .map_err(|e| chain_err(format!("seqno {}: {e}", link.seqno)))?;
            }
            for id in &b.sig_ids {
                delegations.insert(*id, kid.clone());
            }
            let info = user.keys.entry(kid.clone()).or_insert_with(|| KeyInfo {
                kid: kid.clone(),
                sibkey,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: b.ctime,
                revoked_at: None,
            });
            info.sibkey = sibkey;
            info.status = KeyStatus::Active;
            info.revoked_at = None;
            info.delegated_ctime = b.ctime;
            if parent.is_some() {
                info.parent = parent;
            }
        }

        if b.typ == "per_user_key" {
            let p = &j["body"]["per_user_key"];
            let generation = p["generation"]
                .as_u64()
                .filter(|g| *g > 0)
                .ok_or_else(|| chain_err("bad PUK generation"))?;
            let sig_kid = kid_at(j, "per_user_key", "signing_kid")?;
            let enc_kid = kid_at(j, "per_user_key", "encryption_kid")?;
            let rs = p["reverse_sig"]
                .as_str()
                .ok_or_else(|| chain_err("per_user_key without reverse_sig"))?;
            verify_reverse_sig(j, &["per_user_key"], rs, &sig_kid)
                .map_err(|e| chain_err(format!("seqno {}: PUK {e}", link.seqno)))?;
            let generation =
                u32::try_from(generation).map_err(|_| chain_err("PUK generation too large"))?;
            user.puks.insert(
                generation,
                PukPublic {
                    generation,
                    sig_kid,
                    enc_kid,
                    seqno: link.seqno,
                    signed_by: b.kid.clone(),
                },
            );
        }

        // Revocations: by sig id (only ones that delegated a key count) and by kid.
        if revokes {
            let r = &j["body"]["revoke"];
            let list = |one: &str, many: &str| -> Vec<String> {
                let mut v: Vec<String> = r[one].as_str().map(str::to_string).into_iter().collect();
                v.extend(
                    r[many]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|x| x.as_str().map(str::to_string)),
                );
                v
            };
            let mut revoked: Vec<Kid> = Vec::new();
            for sid in list("sig_id", "sig_ids") {
                let base = sid
                    .get(..64)
                    .and_then(|h| hex32(h).ok())
                    .ok_or_else(|| chain_err(format!("bad sig id {sid}")))?;
                revoked.extend(delegations.get(&base).cloned());
            }
            for k in list("kid", "kids") {
                revoked.push(Kid::from_hex(&k)?);
            }
            for k in revoked {
                if let Some(info) = user.keys.get_mut(&k) {
                    info.status = KeyStatus::Revoked;
                    info.revoked_at = Some((link.seqno, b.ctime));
                }
            }
        }

        // Devices (UpdateDevices).
        if let Some(d) = j["body"]["device"].as_object() {
            let id = d
                .get("id")
                .and_then(Json::as_str)
                .ok_or_else(|| chain_err("device without id"))?;
            let dev = user
                .devices
                .entry(id.to_string())
                .or_insert_with(|| Device {
                    id: id.into(),
                    ..Default::default()
                });
            if let Some(n) = d.get("name").and_then(Json::as_str) {
                dev.name = n.into();
            }
            if let Some(t) = d.get("type").and_then(Json::as_str) {
                dev.typ = t.into();
            }
            if let Some(s) = d.get("status").and_then(Json::as_i64) {
                dev.status = s;
            }
            if let Some(k) = d.get("kid").and_then(Json::as_str) {
                user.kid_to_device.insert(Kid::from_hex(k)?, id.to_string());
            }
        }
    }
    for k in user.keys.values() {
        if k.sibkey
            && k.status == KeyStatus::Active
            && !k.kid.is_nacl()
            && let Some(p) = pgp.iter().find(|p| p.kid == k.kid)
        {
            user.pgp_fingerprints
                .insert(k.kid.clone(), p.fingerprint.clone());
        }
    }
    Ok((user, links))
}

fn kid_at(j: &Json, section: &str, field: &str) -> Result<Kid> {
    Kid::from_hex(
        jstr(j, &["body", section, field])
            .ok_or_else(|| chain_err(format!("missing body.{section}.{field}")))?,
    )
}

/// [`verify_reverse_sig`], also accepting a PGP reverse signature by a delegated PGP key.
fn verify_reverse_sig_any(
    link: &Json,
    section: &[&str],
    sig: &str,
    kid: &Kid,
    pgp: &[PgpKey],
) -> Result<(), String> {
    if !sig.contains("BEGIN PGP") {
        return verify_reverse_sig(link, section, sig, kid);
    }
    let data = crate::pgp::verify(sig, &pgp_keys_for(pgp, kid), crate::pgp::MAX_SIGNED)
        .map_err(|e| format!("reverse sig: {e}"))?;
    let signed: Json =
        serde_json::from_slice(&data).map_err(|_| "reverse sig payload is not JSON")?;
    reverse_payload_matches(link, section, &signed)
}

fn reverse_payload_matches(link: &Json, section: &[&str], signed: &Json) -> Result<(), String> {
    let mut expect = link.clone();
    let mut at = &mut expect["body"];
    for k in section {
        at = &mut at[*k];
    }
    at["reverse_sig"] = Json::Null;
    if signed != &expect {
        return Err("reverse sig payload does not match the link".into());
    }
    Ok(())
}

/// Check a reverse signature: `sig` (armored v0 NaclSigInfo by `kid`) must sign the link JSON with
/// `body.<section...>.reverse_sig` set to null (`VerifyReverseSig`; compared as parsed JSON).
pub(crate) fn verify_reverse_sig(
    link: &Json,
    section: &[&str],
    sig: &str,
    kid: &Kid,
) -> Result<(), String> {
    let si = NaclSigInfo::from_armored(sig).map_err(|e| format!("reverse sig: {e}"))?;
    if &si.kid != kid {
        return Err("reverse sig made by the wrong key".into());
    }
    let signed: Json =
        serde_json::from_slice(si.verify().map_err(|_| "reverse sig does not verify")?)
            .map_err(|_| "reverse sig payload is not JSON")?;
    reverse_payload_matches(link, section, &signed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_authoritative_lookup_absence_is_a_definitive_account_failure() {
        for code in [SC_NOT_FOUND, SC_DELETED] {
            let reply = serde_json::json!({"status": {"code": code}});
            assert!(matches!(lookup_status(&reply), Err(Error::AccountUnavailable)));
        }
        assert!(lookup_status(&serde_json::json!({"status": {"code": SC_OK}})).is_ok());
        for reply in [serde_json::json!({}), serde_json::json!({"status": {"code": 500, "desc": "deleted"}})] {
            assert!(matches!(lookup_status(&reply), Err(Error::Decode(_))));
        }
    }

    /// Only the lookup for verifying former teammates asks for deleted accounts.
    #[tokio::test]
    async fn only_uid_or_deleted_lookups_load_deleted_accounts() {
        let uid = uid_from_username("gone");
        let uid = uid.as_str();
        let reply = serde_json::json!({
            "status": {"code": 0, "name": "OK"},
            "them": {"id": uid, "basics": {"username": "gone"}, "public_keys": {"all_bundles": []}},
        });
        let (api, server) = crate::test_http::serve(vec![reply.clone(), reply]).await;
        assert_eq!(lookup(&api, UserRef::UidOrDeleted(uid)).await.unwrap().uid, uid);
        assert!(lookup(&api, UserRef::UidOrDeleted("4dc0d4ad7ef9a0b4e5d0d4b4b3ee3f19")).await.is_err());
        let requests = server.await.unwrap();
        assert!(requests.iter().all(|r| r.target.contains("load_deleted=1")), "{:?}", requests.iter().map(|r| &r.target).collect::<Vec<_>>());

        let (api, server) = crate::test_http::serve(vec![serde_json::json!({"status": {"code": 0, "name": "OK"}})]).await;
        assert!(matches!(lookup(&api, UserRef::Uid(uid)).await, Err(Error::Decode(_))));
        assert!(!server.await.unwrap()[0].target.contains("load_deleted"));
    }

    #[test]
    fn reset_members_are_left_out_of_boxes() {
        let kid = Kid::from_hex("0120f6104b74f8be7921096f97bf7d793a9afbaf60b2649226a5b2bf2b3aedde1fa80a").unwrap();
        let mut u = User {
            uid: "u".into(),
            eldest: Some(kid),
            subchain_start: 10,
            tail: Some((12, [0; 32])),
            ..Default::default()
        };
        // An earlier incarnation: verifiably reset, no box and no error.
        assert!(matches!(box_recipient_unless_reset(&u, "u%1"), Ok(None)));
        assert!(box_recipient(&u, "u%1").is_err());
        // The current one without a usable key, a later or a malformed one: errors.
        assert!(box_recipient_unless_reset(&u, "u%10").is_err());
        assert!(box_recipient_unless_reset(&u, "u%11").is_err());
        assert!(box_recipient_unless_reset(&u, "u%0").is_err());
        assert!(box_recipient_unless_reset(&u, "v%1").is_err());
        // Reset with no links since (the leaf has no eldest key).
        u.eldest = None;
        u.subchain_start = 0;
        assert!(matches!(box_recipient_unless_reset(&u, "u%10"), Ok(None)));
        assert!(box_recipient_unless_reset(&u, "u%13").is_err());
    }

    #[test]
    fn search_results() {
        let r: Json = serde_json::from_str(
            r#"{"status":{"code":0},"list":[
                {"keybase":{"username":"Alice","uid":"0123456789abcdef0123456789abcd19","full_name":" Alice A. "}},
                {"service":{"service_name":"twitter","username":"x"}},
                {"keybase":{"username":"bad name","uid":"0123456789abcdef0123456789abcd19"}},
                {"keybase":{"username":"bob","uid":"0123456789abcdef0123456789abce19","full_name":""}}]}"#,
        )
        .unwrap();
        let hits = parse_search(&r);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].username, "alice");
        assert_eq!(hits[0].full_name.as_deref(), Some("Alice A."));
        assert_eq!(hits[1].full_name, None);
    }

    #[test]
    fn uid_derivation() {
        assert_eq!(
            uid_from_username("RKBA249306"),
            "87616a9b7d025881c505a97a8558f819"
        );
    }
}
