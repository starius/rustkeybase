//! The Keybase Merkle tree (docs/protocol/merkle.md): signed roots, skip sequences between roots,
//! and paths from a root to user and team leaves.
//!
//! [`Merkle`] holds the last verified root. Every newer root must link back to it by skip
//! pointers. Before any root has been stored, the hard-coded checkpoint plays that role (stricter
//! than Go, which trusts its first root on the signature alone). With a [`RootStore`] (the vault)
//! every newer root is saved before use, so a server cannot roll the tree back across restarts either.
//!
//! The pure parts ([`Root::from_reply`], [`verify_skip_sequence`], [`check_user_reply`],
//! [`check_team_reply`]) are separate from the fetching so they can be tested offline on
//! recorded replies.

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{Kid, NaclSigInfo, sha256, sha512};
use crate::error::{Error, Result};
use crate::user::{LinkId, uid_from_username};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The Ed25519 production key that signs roots (`MerkleProdKIDs`, `libkb/constants.go:171-174`;
/// the other one is PGP and is not used by current roots).
pub const MERKLE_KID: &str =
    "01209ec31411b9b287f62630c2486005af27548ba62a59bbc802e656b888991a20230a";

/// The production checkpoint (`libkb/merkle_checkpoint.go:27-30`): no root may be older, and
/// without a stored root, new roots must link back to it.
pub const CHECKPOINT_SEQNO: u64 = 5323658;
const CHECKPOINT_HASH_META: &str =
    "fcaedac1f83bd44afa9b536d119c7936a66c938029c29b7e93d49980029873b1";
const CHECKPOINT_CTIME: i64 = 1557254350;

/// A root is reused for lookups for this long after it was fetched (`DefaultMerkleRootFreshness`).
pub const FRESHNESS: Duration = Duration::from_secs(60);
/// Roots older than this by the local clock are refused (Go has no such bound; roots are normally
/// minutes old).
pub const MAX_ROOT_AGE_SECS: i64 = 7 * 24 * 3600;
/// Chat messages are sent with a root at most this old (`ChatBoxerMerkleFreshness`).
pub const CHAT_FRESHNESS: Duration = Duration::from_secs(600);
/// Backwards ctime drift allowed per skip step and in total (`SkipSequence.verify`).
const MAX_DRIFT_SECS: i64 = 300;
/// `merkle/path` status asking for a newer root (`SCMerkleUpdateRoot`).
const SC_MERKLE_UPDATE_ROOT: i64 = 300;
const NODE_TYPE_INTERIOR: i64 = 1;
const NODE_TYPE_LEAF: i64 = 2;
const MAX_PATH_RETRIES: usize = 5;

fn merkle_err(m: impl std::fmt::Display) -> Error {
    Error::Merkle(m.to_string())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn hex_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    hex::decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| merkle_err(format!("bad {N}-byte hex {s:?}")))
}

/// The last verified root as stored in the vault: enough to check the skip pointer to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootPin {
    pub seqno: u64,
    /// Hex `SHA256(payload_json)`.
    pub hash_meta: String,
    pub ctime: i64,
}

impl RootPin {
    pub fn checkpoint() -> RootPin {
        RootPin {
            seqno: CHECKPOINT_SEQNO,
            hash_meta: CHECKPOINT_HASH_META.into(),
            ctime: CHECKPOINT_CTIME,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Roots

/// A parsed root payload (`payload_json`); signature-checked only if it came from [`Root::from_reply`].
#[derive(Clone, Debug)]
pub struct Root {
    pub seqno: u64,
    /// `SHA256(payload_json)`: what skip pointers and `merkle_root` link fields refer to.
    pub hash_meta: [u8; 32],
    pub ctime: i64,
    /// `body.root`: SHA-512 of the top node of the main tree (also the chat header's `hash`).
    pub root_hash: [u8; 64],
    /// `body.legacy_uid_root`: SHA-256 of the top node of the username -> uid tree.
    pub legacy_uid_root: Option<[u8; 32]>,
    pub skips: BTreeMap<u64, [u8; 32]>,
    /// `body.pvl_hash`: hex SHA-512 of the current proof-validation kit (identify.md §3).
    pub pvl_hash: Option<String>,
    /// `body.proof_services_hash`: hex SHA-512 of the parameterized proof services kit.
    pub proof_services_hash: Option<String>,
}

impl Root {
    /// Parse a `payload_json` string (not signature-checked).
    pub fn parse_payload(payload: &str) -> Result<Root> {
        let p: Json = serde_json::from_str(payload)?;
        let b = &p["body"];
        if b["type"] != "merkle_root" {
            return Err(merkle_err("payload is not a merkle_root"));
        }
        let seqno = b["seqno"]
            .as_u64()
            .ok_or_else(|| merkle_err("root without seqno"))?;
        let skips = b["skips"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| {
                let s = k
                    .parse()
                    .map_err(|_| merkle_err(format!("bad skip index {k:?}")))?;
                Ok((s, hex_fixed(v.as_str().unwrap_or(""))?))
            })
            .collect::<Result<_>>()?;
        Ok(Root {
            seqno,
            hash_meta: sha256(payload.as_bytes()),
            ctime: p["ctime"]
                .as_i64()
                .ok_or_else(|| merkle_err("root without ctime"))?,
            root_hash: hex_fixed(b["root"].as_str().unwrap_or(""))?,
            legacy_uid_root: b["legacy_uid_root"].as_str().map(hex_fixed).transpose()?,
            skips,
            pvl_hash: b["pvl_hash"].as_str().map(str::to_string),
            proof_services_hash: b["proof_services_hash"].as_str().map(str::to_string),
        })
    }

    /// Parse and verify a root as served by `merkle/root` (or embedded in `merkle/path`): the
    /// signature by [`MERKLE_KID`] over the exact `payload_json`, the skip table shape, and the
    /// checkpoint lower bound.
    pub fn from_reply(r: &Json) -> Result<Root> {
        let payload = r["payload_json"]
            .as_str()
            .ok_or_else(|| merkle_err("root without payload_json"))?;
        let sig = r["sigs"][MERKLE_KID]["sig"]
            .as_str()
            .ok_or_else(|| merkle_err("root not signed by the pinned Merkle key"))?;
        let si = NaclSigInfo::from_armored(sig)?;
        if si.kid.to_hex() != MERKLE_KID {
            return Err(merkle_err("root signature made by the wrong key"));
        }
        // NaclVerifyWithPayload: an embedded payload must be the payload; detached sigs carry none.
        let mut si = si;
        if !si.payload.is_empty() && si.payload != payload.as_bytes() {
            return Err(merkle_err("root signature is over another payload"));
        }
        si.payload = payload.as_bytes().to_vec();
        if !matches!(si.version, 0 | 1) {
            return Err(merkle_err("unexpected root signature version"));
        }
        si.verify().map_err(|_| merkle_err("bad root signature"))?;
        let root = Root::parse_payload(payload)?;
        if r["seqno"].as_u64().is_some_and(|s| s != root.seqno) {
            return Err(merkle_err("reply seqno is not the signed seqno"));
        }
        if root.seqno < CHECKPOINT_SEQNO {
            return Err(merkle_err(format!(
                "root {} is older than the checkpoint {CHECKPOINT_SEQNO}",
                root.seqno
            )));
        }
        let want = expected_root_skips(root.seqno);
        if root.skips.keys().copied().ne(want.iter().rev().copied()) {
            return Err(merkle_err(format!(
                "root {} has the wrong skip table",
                root.seqno
            )));
        }
        Ok(root)
    }

    pub fn pin(&self) -> RootPin {
        RootPin {
            seqno: self.seqno,
            hash_meta: hex::encode(self.hash_meta),
            ctime: self.ctime,
        }
    }
}

/// Skip table keys of a root at `seqno` (`computeExpectedRootSkips`): `seqno - 2^i` for
/// `0 <= i < ceil(log2 seqno)`, in decreasing order.
pub fn expected_root_skips(seqno: u64) -> Vec<u64> {
    if seqno <= 1 {
        return Vec::new();
    }
    let high = 64 - (seqno - 1).leading_zeros();
    (0..high).map(|i| seqno - (1u64 << i)).collect()
}

/// Intermediate roots of the skip sequence from `new` down to `last`
/// (`computeLogPatternMerkleSkips`): subtract the set bits of `new - last` from the highest,
/// leaving out the lowest.
pub fn expected_skip_sequence(last: u64, new: u64) -> Vec<u64> {
    let d = new.saturating_sub(last);
    let bits: Vec<u64> = (0..64).map(|i| 1u64 << i).filter(|b| d & b != 0).collect();
    let mut cur = new;
    bits.iter()
        .skip(1)
        .rev()
        .map(|b| {
            cur -= b;
            cur
        })
        .collect()
}

/// Check that `new` links back to `last` through `skips` (the reply's `skips`: intermediate
/// payload strings, newest first) as `SkipSequence.verify` does.
pub fn verify_skip_sequence(new: &Root, skips: &[String], last: &RootPin) -> Result<()> {
    if new.seqno <= last.seqno {
        return Err(merkle_err("skip sequence must go back in time"));
    }
    let want = expected_skip_sequence(last.seqno, new.seqno);
    let mids = skips
        .iter()
        .map(|s| Root::parse_payload(s))
        .collect::<Result<Vec<_>>>()?;
    if mids.iter().map(|r| r.seqno).ne(want.iter().copied()) {
        return Err(merkle_err(format!(
            "wrong skip sequence from {} to {}",
            new.seqno, last.seqno
        )));
    }
    let last_hash: [u8; 32] = hex_fixed(&last.hash_meta)?;
    let mut drift = 0;
    for (i, r) in std::iter::once(new).chain(&mids).enumerate() {
        let (next_seqno, next_hash, next_ctime) = match mids.get(i) {
            Some(m) => (m.seqno, m.hash_meta, m.ctime),
            None => (last.seqno, last_hash, last.ctime),
        };
        if r.skips.get(&next_seqno) != Some(&next_hash) {
            return Err(merkle_err(format!(
                "skip pointer mismatch at {} -> {next_seqno}",
                r.seqno
            )));
        }
        if next_ctime > r.ctime {
            let d = next_ctime - r.ctime;
            if d > MAX_DRIFT_SECS {
                return Err(merkle_err(format!("out of order ctimes at {}", r.seqno)));
            }
            drift += d;
        }
    }
    if drift > MAX_DRIFT_SECS {
        return Err(merkle_err("too much clock drift in the skip sequence"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Paths and leaves

/// `(seqno, link id)` of a chain tail as committed in a leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Triple {
    pub seqno: u64,
    pub link_id: LinkId,
}

/// Walk a `merkle/path` reply's `path` from `top` (`PathSteps.VerifyPath`) and return the leaf
/// value stored under `id`. Unlike Go, a path that does not end in a leaf containing `id` is an
/// error, not an absence: we only look up users and teams that must exist.
pub fn verify_path(top: &[u8], id: &str, path: &Json) -> Result<Json> {
    verify_path_opt(top, id, path)?
        .ok_or_else(|| merkle_err(format!("{id} is not in the Merkle tree")))
}

/// [`verify_path`], where absence is an answer (as in Go): an interior node without the
/// child on `id`'s path, or the final leaf node without `id` (audit pre-probes look for
/// absence).
pub fn verify_path_opt(top: &[u8], id: &str, path: &Json) -> Result<Option<Json>> {
    let steps = path
        .as_array()
        .ok_or_else(|| merkle_err("path is not a list"))?;
    let mut curr = top.to_vec();
    for (i, step) in steps.iter().enumerate() {
        let val = step["node"]["val"]
            .as_str()
            .ok_or_else(|| merkle_err(format!("path step {i} without node")))?;
        let h: Vec<u8> = match curr.len() {
            64 => sha512(val.as_bytes()).to_vec(),
            32 => sha256(val.as_bytes()).to_vec(),
            _ => return Err(merkle_err("bad node hash length")),
        };
        if h != curr {
            return Err(merkle_err(format!("node hash mismatch at level {i}")));
        }
        let node: Json = serde_json::from_str(val)?;
        // The tree branches on one hex digit per level: the node at level `i` covers
        // `id[..i]`, and an interior node's children are keyed by `id[..i + 1]`-long prefixes.
        // Derived here, not taken from the server's `prefix`, so that a valid node cannot
        // "prove" absence through a child key it could never hold.
        let own = id
            .get(..i)
            .ok_or_else(|| merkle_err(format!("path deeper than {id}")))?;
        let tab = node["tab"]
            .as_object()
            .ok_or_else(|| merkle_err(format!("node without a table at level {i}")))?;
        match node["type"].as_i64() {
            Some(NODE_TYPE_INTERIOR) => {
                let want = id
                    .get(..i + 1)
                    .ok_or_else(|| merkle_err(format!("path deeper than {id}")))?;
                let prefix = step["prefix"].as_str().unwrap_or("");
                if prefix != want {
                    return Err(merkle_err(format!("path prefix mismatch at level {i}")));
                }
                if tab.is_empty() || tab.keys().any(|k| k.len() != i + 1 || !k.starts_with(own)) {
                    return Err(merkle_err(format!("malformed interior node at level {i}")));
                }
                match &tab.get(want) {
                    None | Some(Json::Null) => {
                        // Absence counts only at the end of the path.
                        if i != steps.len() - 1 {
                            return Err(merkle_err(format!("path continues past level {i}")));
                        }
                        return Ok(None);
                    }
                    Some(c) => {
                        curr = hex::decode(c.as_str().unwrap_or("")).map_err(|_| {
                            merkle_err(format!("bad child {want:?} at level {i}"))
                        })?;
                    }
                }
            }
            Some(NODE_TYPE_LEAF) if i == steps.len() - 1 => {
                if tab.keys().any(|k| !k.starts_with(own)) {
                    return Err(merkle_err(format!("malformed leaf node at level {i}")));
                }
                let leaf = &node["tab"][id];
                return Ok((!leaf.is_null()).then(|| leaf.clone()));
            }
            _ => return Err(merkle_err(format!("bad node at level {i}"))),
        }
    }
    Err(merkle_err(format!("path for {id} does not end in a leaf")))
}

/// `[]` (absent) or `[seqno, link_id_hex, sig_id_hex?]` (`parseTriple`).
fn parse_triple(v: &Json) -> Result<Option<Triple>> {
    let a = match v {
        Json::Null => return Ok(None),
        Json::Array(a) if a.is_empty() => return Ok(None),
        Json::Array(a) if (2..=3).contains(&a.len()) => a,
        _ => return Err(merkle_err("bad leaf triple")),
    };
    Ok(Some(Triple {
        seqno: a[0]
            .as_u64()
            .filter(|&s| s > 0)
            .ok_or_else(|| merkle_err("bad triple seqno"))?,
        link_id: hex_fixed(a[1].as_str().unwrap_or(""))?,
    }))
}

/// One verified entry of a user's reset chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reset {
    pub reset_seqno: u64,
    /// `true` for an account deletion.
    pub delete: bool,
    /// The user's public chain seqno when the reset happened.
    pub public_seqno: u64,
    pub ctime: i64,
    /// The Merkle root the reset was made at (`merkle_root.seqno`, hash-chained to the leaf).
    pub merkle_seqno: u64,
}

/// What the Merkle tree says about a user.
#[derive(Clone, Debug)]
pub struct UserLeaf {
    pub uid: String,
    /// Normalized (lowercase) username, bound to the uid.
    pub username: String,
    /// Sigchain tail; `None` for a user without links.
    pub tail: Option<Triple>,
    /// Eldest KID of the current subchain; `None` if the account was reset and has no new eldest
    /// link (or never had one).
    pub eldest: Option<Kid>,
    pub resets: Vec<Reset>,
    pub root_seqno: u64,
}

/// What the Merkle tree says about a team.
#[derive(Clone, Debug)]
pub struct TeamLeaf {
    /// Visible chain tail (private triple for private teams, public for public ones).
    pub tail: Option<Triple>,
    /// Server-asserted (not committed) hidden chain length, if the server sent it.
    pub last_hidden_seqno: Option<u64>,
    pub root_seqno: u64,
}

/// A leaf at a historical root (`MerkleGenericLeaf`): public and private chain tails.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenericLeaf {
    pub public: Option<Triple>,
    pub private: Option<Triple>,
    /// A user's eldest KID then (v2 user leaves; `None` for teams, v1 leaves, reset users).
    pub eldest: Option<Kid>,
}

/// Which historical root to look up a leaf at.
#[derive(Clone, Copy, Debug)]
pub enum At {
    /// A root by seqno (`LookupLeafAtSeqno`).
    Seqno(u64),
    /// The root a chain link names (`LookupLeafAtHashMeta`; roots before the checkpoint are
    /// bumped to the checkpoint, as Go's `merkleLookupTripleInPast` does).
    Root(crate::team::MerkleRef),
}

/// Parse a user or team leaf (`[2, public, private, ...]`, or a v1 user's bare triple).
fn parse_generic_leaf(leaf: &Json) -> Result<GenericLeaf> {
    let a = leaf
        .as_array()
        .filter(|a| a.len() >= 2)
        .ok_or_else(|| merkle_err("bad leaf"))?;
    if a[1].is_string() {
        return Ok(GenericLeaf {
            public: parse_triple(leaf)?,
            ..Default::default()
        });
    }
    if a[0].as_i64() != Some(2) {
        return Err(merkle_err(format!("unknown leaf version {}", a[0])));
    }
    Ok(GenericLeaf {
        public: parse_triple(&a[1])?,
        private: a.get(2).map(parse_triple).transpose()?.flatten(),
        // Only users carry it; the caller knows which kind of leaf it asked for.
        eldest: a
            .get(3)
            .and_then(Json::as_str)
            .and_then(|k| Kid::from_hex(k).ok()),
    })
}

/// Verify a historical `merkle/path` reply (`lookupLeafHistorical`): the reply's root must be
/// the one asked for (by seqno or hash), and `current` (a verified root) must link back to it
/// through the reply's skip sequence, which binds the old root without its signature. Returns
/// the old root and the leaf of `id` in it (`None`: absent).
pub fn check_historical_reply(
    current: &Root,
    at: At,
    id: &str,
    r: &Json,
) -> Result<(Root, Option<GenericLeaf>)> {
    let payload = r["root"]["payload_json"].as_str();
    let old = match payload {
        Some(p) => Root::parse_payload(p)?,
        // The server answers at our current root with its seqno only.
        None if r["root"]["seqno"].as_u64() == Some(current.seqno) => current.clone(),
        None => return Err(merkle_err("historical path without a root")),
    };
    match at {
        At::Seqno(s) if old.seqno != s => {
            return Err(merkle_err(format!("asked for root {s}, got {}", old.seqno)));
        }
        At::Root(m) if old.hash_meta != m.hash_meta || old.seqno != m.seqno => {
            return Err(merkle_err(format!(
                "root {} does not have the hash asked for",
                old.seqno
            )));
        }
        _ => {}
    }
    if old.seqno > current.seqno {
        return Err(merkle_err(format!(
            "historical root {} is newer than ours ({})",
            old.seqno, current.seqno
        )));
    }
    if old.seqno < current.seqno {
        let skips: Vec<String> = match &r["skips"] {
            Json::Null => Vec::new(),
            v => serde_json::from_value(v.clone())?,
        };
        verify_skip_sequence(current, &skips, &old.pin())?;
    } else if old.hash_meta != current.hash_meta {
        return Err(merkle_err(format!(
            "two different Merkle roots at seqno {}",
            old.seqno
        )));
    }
    let leaf = verify_path_opt(&old.root_hash, id, &r["path"])?
        .map(|l| parse_generic_leaf(&l))
        .transpose()?;
    Ok((old, leaf))
}

/// Verify a user's reset chain (`MerkleResets.verifyAndLoad`) against the leaf's
/// `[reset_seqno, sha512_hex]` tail.
pub fn verify_reset_chain(tail: &Json, chain: &Json) -> Result<Vec<Reset>> {
    let links: Vec<&str> = chain
        .as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap_or("")).collect())
        .unwrap_or_default();
    let (count, mut want) = match tail {
        Json::Null => (0, None),
        Json::Array(a) if a.is_empty() => (0, None),
        Json::Array(a) if a.len() == 2 => (
            a[0].as_u64().ok_or_else(|| merkle_err("bad reset tail"))?,
            Some(hex_fixed::<64>(a[1].as_str().unwrap_or(""))?),
        ),
        _ => return Err(merkle_err("bad reset chain tail")),
    };
    if count != links.len() as u64 {
        return Err(merkle_err(format!(
            "reset chain has {} links, the tree says {count}",
            links.len()
        )));
    }
    let mut out = Vec::new();
    for (i, s) in links.iter().enumerate().rev() {
        if want != Some(sha512(s.as_bytes())) {
            return Err(merkle_err(format!(
                "reset chain hash mismatch at {}",
                i + 1
            )));
        }
        // Go decodes these fields from raw tokens and folds field-name case. The server's
        // links are plain (no escapes, lowercase names, no free text): refuse anything
        // else, so no link is read differently from Go.
        let l: Json = serde_json::from_str(s)?;
        if s.contains('\\') || !plain_keys(&l) || !l.is_object() || repeated_field(s) {
            return Err(merkle_err(format!("unexpected reset link encoding at {}", i + 1)));
        }
        // Go's typed fields: an object (or nothing), and integers (null or missing is 0).
        let bad = || merkle_err(format!("bad reset link at {}", i + 1));
        if !matches!(l["prev"], Json::Null | Json::Object(_)) || !matches!(l["merkle_root"], Json::Null | Json::Object(_)) {
            return Err(bad());
        }
        let int = |v: &Json| match v {
            Json::Null => Ok(0),
            v => v.as_i64().ok_or_else(bad),
        };
        let (public_seqno, ctime, merkle_seqno) = (
            int(&l["prev"]["public_seqno"])?,
            int(&l["ctime"])?,
            int(&l["merkle_root"]["seqno"])?,
        );
        if l["reset_seqno"].as_u64() != Some(i as u64 + 1) {
            return Err(merkle_err(format!("wrong reset seqno at {}", i + 1)));
        }
        // As Go's `ResetType.UnmarshalJSON`: the server writes "reset" or "delete"; 1 and 2
        // are accepted too, anything else is an error. A missing field is never decoded,
        // so it keeps the zero type (not a delete).
        let delete = match l.get("type") {
            None => false,
            Some(Json::String(t)) if t == "reset" => false,
            Some(Json::String(t)) if t == "delete" => true,
            Some(t) if t.as_u64() == Some(1) => false,
            Some(t) if t.as_u64() == Some(2) => true,
            Some(t) => return Err(merkle_err(format!("bad reset type {t} at {}", i + 1))),
        };
        // `SHA512FromString` reads the string "null" as no predecessor.
        want = match (&l["prev"], &l["prev"]["reset"]) {
            (Json::Null | Json::Object(_), Json::Null) => None,
            (_, Json::String(h)) if h == "null" => None,
            (_, Json::String(h)) => Some(hex_fixed::<64>(h)?),
            _ => return Err(merkle_err(format!("bad reset prev at {}", i + 1))),
        };
        out.push(Reset {
            reset_seqno: i as u64 + 1,
            delete,
            public_seqno: u64::try_from(public_seqno).map_err(|_| bad())?,
            ctime,
            merkle_seqno: u64::try_from(merkle_seqno).map_err(|_| bad())?,
        });
    }
    if want.is_some() {
        return Err(merkle_err("first reset link has a prev"));
    }
    out.reverse();
    if out.iter().any(|r| r.delete) && !out.last().is_some_and(|r| r.delete) {
        return Err(merkle_err(
            "a delete in the reset chain is not the last link",
        ));
    }
    Ok(out)
}

/// Whether some object in the JSON text `s` names a field twice. Decoded, only one of the
/// values is kept, while Go merges repeated objects: a repeat could hide what Go reads.
fn repeated_field(s: &str) -> bool {
    use serde::de::{Deserializer, Error, MapAccess, SeqAccess, Visitor};
    struct Walk;
    impl<'de> serde::Deserialize<'de> for Walk {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            d.deserialize_any(Walk)
        }
    }
    impl<'de> Visitor<'de> for Walk {
        type Value = Walk;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> std::result::Result<Walk, A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(k) = m.next_key::<String>()? {
                if !seen.insert(k) {
                    return Err(A::Error::custom("repeated field"));
                }
                m.next_value::<Walk>()?;
            }
            Ok(Walk)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Walk, A::Error> {
            while a.next_element::<Walk>()?.is_some() {}
            Ok(Walk)
        }
        fn visit_bool<E>(self, _: bool) -> std::result::Result<Walk, E> { Ok(Walk) }
        fn visit_i64<E>(self, _: i64) -> std::result::Result<Walk, E> { Ok(Walk) }
        fn visit_u64<E>(self, _: u64) -> std::result::Result<Walk, E> { Ok(Walk) }
        fn visit_f64<E>(self, _: f64) -> std::result::Result<Walk, E> { Ok(Walk) }
        fn visit_str<E>(self, _: &str) -> std::result::Result<Walk, E> { Ok(Walk) }
        fn visit_unit<E>(self) -> std::result::Result<Walk, E> { Ok(Walk) }
    }
    serde_json::from_str::<Walk>(s).is_err()
}

/// Whether every field name in `v` (nested ones too) is plain lowercase ASCII.
fn plain_keys(v: &Json) -> bool {
    match v {
        Json::Object(m) => m.iter().all(|(k, v)| {
            k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') && plain_keys(v)
        }),
        Json::Array(a) => a.iter().all(plain_keys),
        _ => true,
    }
}

/// Bind `username` to `uid` (`verifyUsername`): modern uids are derived from the name; legacy
/// ones need a path in the username tree.
fn verify_username(root: &Root, uid: &str, r: &Json) -> Result<String> {
    let name = r["username"]
        .as_str()
        .ok_or_else(|| merkle_err("path reply without username"))?;
    let cased = r["username_cased"].as_str().unwrap_or(name);
    if uid_from_username(name) == uid
        || (cased.to_lowercase() == name && uid_from_cased(cased) == uid)
    {
        return Ok(name.to_string());
    }
    let top = root
        .legacy_uid_root
        .ok_or_else(|| merkle_err("root without a legacy uid tree"))?;
    let key = hex::encode(sha256(name.to_lowercase().as_bytes()));
    let leaf = verify_path(&top, &key, &r["uid_proof_path"])?;
    if leaf.as_str() != Some(uid) {
        return Err(merkle_err(format!("{name} maps to {leaf}, not {uid}")));
    }
    Ok(name.to_string())
}

/// `checkUIDAgainstCasedUsername`: a few old accounts hash the name as cased.
fn uid_from_cased(cased: &str) -> String {
    format!("{}19", hex::encode(&sha256(cased.as_bytes())[..15]))
}

fn check_path_root(root: &Root, r: &Json) -> Result<()> {
    if r["root"]["seqno"].as_u64() != Some(root.seqno) {
        return Err(merkle_err(format!(
            "path is for root {}, not {}",
            r["root"]["seqno"], root.seqno
        )));
    }
    Ok(())
}

/// Verify a user's `merkle/path` reply against `root`.
pub fn check_user_reply(root: &Root, uid: &str, r: &Json) -> Result<UserLeaf> {
    check_path_root(root, r)?;
    if r["uid"].as_str() != Some(uid) {
        return Err(merkle_err(format!(
            "path reply is for {}, not {uid}",
            r["uid"]
        )));
    }
    let leaf = verify_path(&root.root_hash, uid, &r["path"])?;
    let a = leaf
        .as_array()
        .filter(|a| a.len() >= 2)
        .ok_or_else(|| merkle_err("bad user leaf"))?;
    // Version 1 leaves are a bare triple (element 1 is the link id string).
    let (tail, eldest, reset_tail) = if a[1].is_string() {
        (parse_triple(&leaf)?, None, Json::Null)
    } else {
        if a[0].as_i64() != Some(2) {
            return Err(merkle_err(format!("unknown user leaf version {}", a[0])));
        }
        let eldest = match a.get(3) {
            Some(Json::String(k)) => Some(Kid::from_hex(k)?),
            None | Some(Json::Null) => None,
            Some(_) => return Err(merkle_err("bad eldest KID in leaf")),
        };
        (
            parse_triple(&a[1])?,
            eldest,
            a.get(4).cloned().unwrap_or(Json::Null),
        )
    };
    Ok(UserLeaf {
        uid: uid.into(),
        username: verify_username(root, uid, r)?,
        tail,
        eldest,
        resets: verify_reset_chain(&reset_tail, &r["reset_chain"])?,
        root_seqno: root.seqno,
    })
}

/// Verify a team's `merkle/path` reply against `root`.
pub fn check_team_reply(root: &Root, team_id: &str, public: bool, r: &Json) -> Result<TeamLeaf> {
    check_path_root(root, r)?;
    let leaf = verify_path(&root.root_hash, team_id, &r["path"])?;
    let a = leaf
        .as_array()
        .filter(|a| a.len() >= 3 && a[0].as_i64() == Some(2))
        .ok_or_else(|| merkle_err("bad team leaf"))?;
    let tail = parse_triple(&a[if public { 1 } else { 2 }])?;
    let last_hidden_seqno = match &r["last_hidden_seqno"] {
        Json::Null => None,
        Json::String(s) => Some(s.parse().map_err(|_| merkle_err("bad last_hidden_seqno"))?),
        v => Some(
            v.as_u64()
                .ok_or_else(|| merkle_err("bad last_hidden_seqno"))?,
        ),
    };
    Ok(TeamLeaf {
        tail,
        last_hidden_seqno,
        root_seqno: root.seqno,
    })
}

// ---------------------------------------------------------------------------------------------
// The client

struct State {
    /// The newest verified root (everything later must link back to it).
    anchor: RootPin,
    /// The newest verified root in full, and when it was fetched.
    root: Option<(Root, Instant)>,
}

/// Durable storage of the newest verified root (the vault). It is the floor for every root a
/// [`Merkle`] returns; use one `Merkle` per store.
pub trait RootStore: Send + Sync {
    /// The stored root, if any.
    fn stored(&self) -> Option<RootPin>;
    /// Store `pin` (the client's serialized vault update; never moves the stored root
    /// backwards). An error rejects the root.
    fn save(&self, pin: RootPin) -> futures_util::future::BoxFuture<'static, Result<()>>;
}

/// Make a verified `root` the anchor (and cached root). `stored` is the durable (vault) root:
/// the anchor first catches up with it, and a root behind it (or a different root at its seqno)
/// is refused.
fn commit(state: &Mutex<State>, root: Root, stored: Option<RootPin>) -> Result<Root> {
    let mut st = state.lock().unwrap();
    if let Some(p) = stored {
        catch_up(&mut st, p)?;
    }
    if root.seqno < st.anchor.seqno
        || (root.seqno == st.anchor.seqno && root.pin().hash_meta != st.anchor.hash_meta)
    {
        return Err(merkle_err(format!(
            "Merkle root {} is behind or forks from the stored root {}",
            root.seqno, st.anchor.seqno
        )));
    }
    st.anchor = root.pin();
    st.root = Some((root.clone(), Instant::now()));
    Ok(root)
}

/// Move the anchor up to the durable root `p`; a different root at the same seqno is a fork.
fn catch_up(st: &mut State, p: RootPin) -> Result<()> {
    if p.seqno > st.anchor.seqno {
        st.anchor = p;
        st.root = None;
    } else if p.seqno == st.anchor.seqno && p.hash_meta != st.anchor.hash_meta {
        return Err(merkle_err(format!(
            "the stored Merkle root {} differs from the verified one",
            p.seqno
        )));
    }
    Ok(())
}

/// Merkle client state: the newest verified root. Shared by all loads (and sends) of one session.
pub struct Merkle {
    state: Arc<Mutex<State>>,
    /// Only one root fetch at a time (`latestRootLock`); held until the root is committed.
    fetching: Arc<tokio::sync::Mutex<()>>,
    durable: Option<Arc<dyn RootStore>>,
}

impl Merkle {
    /// Start from a stored root (`None`: from the checkpoint); new roots are kept in memory only.
    pub fn new(stored: Option<RootPin>) -> Merkle {
        Self::build(stored, None)
    }

    /// Start from `store`'s root; every newer root is first saved there, and only used once
    /// that succeeded, and no root behind the stored one is ever returned: a restart can never
    /// fall back behind a root this client relied on.
    pub fn with_store(store: Arc<dyn RootStore>) -> Merkle {
        Self::build(store.stored(), Some(store))
    }

    fn build(stored: Option<RootPin>, durable: Option<Arc<dyn RootStore>>) -> Merkle {
        let anchor = stored
            .filter(|p| p.seqno >= CHECKPOINT_SEQNO)
            .unwrap_or_else(RootPin::checkpoint);
        Merkle {
            state: Arc::new(Mutex::new(State { anchor, root: None })),
            fetching: Default::default(),
            durable,
        }
    }

    /// The newest verified root.
    pub fn pin(&self) -> RootPin {
        self.state.lock().unwrap().anchor.clone()
    }

    /// The durable root (`None` without a store).
    fn floor(&self) -> Option<RootPin> {
        self.durable.as_ref().and_then(|d| d.stored())
    }

    /// Catch the anchor up with the durable root (dropping a cached root behind it); a
    /// different root at the anchor's seqno is a fork.
    fn reconcile(&self) -> Result<()> {
        let Some(p) = self.floor() else {
            return Ok(());
        };
        let mut st = self.state.lock().unwrap();
        catch_up(&mut st, p)
    }

    fn cached(&self, max_age: Duration) -> Result<Option<Root>> {
        self.reconcile()?;
        let st = self.state.lock().unwrap();
        Ok(st
            .root
            .as_ref()
            .filter(|(r, at)| at.elapsed() < max_age && r.seqno == st.anchor.seqno)
            .map(|(r, _)| r.clone()))
    }

    /// The full root at the anchor, if in memory (lets the server answer `skip_last`).
    fn anchor_root(&self) -> Result<(RootPin, Option<Root>)> {
        self.reconcile()?;
        let st = self.state.lock().unwrap();
        let have = st
            .root
            .as_ref()
            .filter(|(r, _)| r.seqno == st.anchor.seqno)
            .map(|(r, _)| r.clone());
        Ok((st.anchor.clone(), have))
    }

    /// A verified root fetched less than `max_age` ago (`FetchRootFromServer`).
    pub async fn root(&self, api: &Api, max_age: Duration) -> Result<Root> {
        if let Some(r) = self.cached(max_age)? {
            return Ok(r);
        }
        let f = self.fetching.clone().lock_owned().await;
        if let Some(r) = self.cached(max_age)? {
            return Ok(r);
        }
        let (anchor, have) = self.anchor_root()?;
        let last = anchor.seqno.to_string();
        let mut args = vec![("c", "1"), ("last", last.as_str())];
        if have.is_some() {
            args.push(("skip_last", "1"));
        }
        let r = api
            .get_json("merkle/root", &args, Auth::None, &[SC_OK])
            .await?;
        self.accept_locked(f, &r, unix_now()).await
    }

    /// Verify a `merkle/root` reply as [`Merkle::root`] does, at local time `now` (for tests).
    pub async fn accept_reply(&self, r: &Json, now: i64) -> Result<Root> {
        let f = self.fetching.clone().lock_owned().await;
        self.accept_locked(f, r, now).await
    }

    /// `fetch` is the held fetch lock. Checks the signature, the link back to the anchor and the
    /// age, then commits (see [`commit`]).
    async fn accept_locked(
        &self,
        fetch: tokio::sync::OwnedMutexGuard<()>,
        r: &Json,
        now: i64,
    ) -> Result<Root> {
        let (anchor, have) = self.anchor_root()?;
        let root = match (&have, r["seqno"].as_u64()) {
            (Some(h), Some(s)) if s == h.seqno && r["payload_json"].is_null() => h.clone(),
            _ => {
                let root = Root::from_reply(r)?;
                let skips: Vec<String> = match &r["skips"] {
                    Json::Null => Vec::new(),
                    s => serde_json::from_value(s.clone())?,
                };
                check_advance(&root, &skips, &anchor)?;
                root
            }
        };
        if now - root.ctime > MAX_ROOT_AGE_SECS {
            return Err(merkle_err(format!(
                "the newest Merkle root ({}) is more than a week old",
                root.seqno
            )));
        }
        let Some(durable) = self.durable.clone() else {
            return commit(&self.state, root, None);
        };
        if root.seqno <= anchor.seqno {
            return commit(&self.state, root, durable.stored());
        }
        // The save and the commit run to completion together even if the caller is cancelled,
        // still under the fetch lock: the in-memory anchor never lags behind the stored one.
        let state = self.state.clone();
        tokio::spawn(async move {
            let _fetch = fetch;
            durable.save(root.pin()).await?;
            commit(&state, root, durable.stored())
        })
        .await
        .map_err(|e| merkle_err(format!("saving the Merkle root: {e}")))?
    }

    /// GET `merkle/path` for the current root, refreshing the root when the server asks to
    /// (`lookupLeafAndPathHelper`); returns the reply and the root it is for.
    async fn path(&self, api: &Api, args: &[(&str, &str)]) -> Result<(Json, Root)> {
        let mut max_age = FRESHNESS;
        for _ in 0..MAX_PATH_RETRIES {
            let root = self.root(api, max_age).await?;
            let tail = root.seqno.to_string();
            let mut q = vec![("c", "1"), ("poll", "10"), ("tail", tail.as_str())];
            q.extend_from_slice(args);
            let r = api
                .get_json(
                    "merkle/path",
                    &q,
                    Auth::Optional,
                    &[SC_OK, SC_MERKLE_UPDATE_ROOT],
                )
                .await?;
            if r["status"]["code"].as_i64() == Some(SC_MERKLE_UPDATE_ROOT) {
                max_age = Duration::ZERO;
                continue;
            }
            return Ok((r, root));
        }
        Err(merkle_err("too many Merkle root refreshes"))
    }

    /// The verified leaf of a user.
    pub async fn lookup_user(&self, api: &Api, uid: &str) -> Result<UserLeaf> {
        let args = [
            ("uid", uid),
            ("load_deleted", "1"),
            ("load_reset_chain", "1"),
        ];
        let (r, root) = self.path(api, &args).await?;
        check_user_reply(&root, uid, &r)
    }

    /// The verified leaf of a team. With a session, the reply also carries `last_hidden_seqno`.
    pub async fn lookup_team(&self, api: &Api, team_id: &str, public: bool) -> Result<TeamLeaf> {
        let (r, root) = self.path(api, &[("leaf_id", team_id)]).await?;
        check_team_reply(&root, team_id, public, &r)
    }

    /// The leaf of `id` (a user or team) at a historical root, bound to our current verified
    /// root by skip pointers (`lookupLeafHistorical`). `None`: not in the tree then.
    pub async fn lookup_leaf_at(&self, api: &Api, id: &str, at: At) -> Result<GenericLeaf> {
        Ok(self
            .lookup_historical(api, id, at)
            .await?
            .1
            .unwrap_or_default())
    }

    /// [`Merkle::lookup_leaf_at`], also returning the historical root.
    pub async fn lookup_historical(
        &self,
        api: &Api,
        id: &str,
        at: At,
    ) -> Result<(Root, Option<GenericLeaf>)> {
        let at = match at {
            At::Root(m) if m.seqno < CHECKPOINT_SEQNO => At::Seqno(CHECKPOINT_SEQNO),
            a => a,
        };
        let (want, start) = match at {
            At::Seqno(s) => (s, ("start_seqno", s.to_string())),
            At::Root(m) => (m.seqno, ("start_hash_meta", hex::encode(m.hash_meta))),
        };
        if want < CHECKPOINT_SEQNO {
            return Err(merkle_err(format!(
                "cannot look up root {want}, before the checkpoint"
            )));
        }
        let mut max_age = FRESHNESS;
        for _ in 0..MAX_PATH_RETRIES {
            let current = self.root(api, max_age).await?;
            if current.seqno < want {
                // Go's `FetchRootFromServerByMinSeqno`.
                max_age = Duration::ZERO;
                continue;
            }
            let tail = current.seqno.to_string();
            let q = [
                ("c", "1"),
                ("poll", "10"),
                ("tail", tail.as_str()),
                ("leaf_id", id),
                ("no_root_sigs", "1"),
                (start.0, start.1.as_str()),
            ];
            let r = api
                .get_json(
                    "merkle/path",
                    &q,
                    Auth::Optional,
                    &[SC_OK, SC_MERKLE_UPDATE_ROOT],
                )
                .await?;
            if r["status"]["code"].as_i64() == Some(SC_MERKLE_UPDATE_ROOT) {
                max_age = Duration::ZERO;
                continue;
            }
            return check_historical_reply(&current, at, id, &r);
        }
        Err(merkle_err("too many Merkle root refreshes"))
    }

    /// Forget the cached root, so the next lookup fetches a fresh one (the anchor stays).
    pub fn expire(&self) {
        self.state.lock().unwrap().root = None;
    }
}

/// A newly fetched root must not be older than the anchor, must equal it at the same seqno, and
/// must link back to it otherwise.
pub fn check_advance(root: &Root, skips: &[String], anchor: &RootPin) -> Result<()> {
    if root.seqno < anchor.seqno {
        return Err(merkle_err(format!(
            "server rolled back the Merkle tree: {} < {}",
            root.seqno, anchor.seqno
        )));
    }
    if root.seqno == anchor.seqno {
        if hex::encode(root.hash_meta) != anchor.hash_meta {
            return Err(merkle_err(format!(
                "two different Merkle roots at seqno {}",
                root.seqno
            )));
        }
        return Ok(());
    }
    verify_skip_sequence(root, skips, anchor)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reset chain as the server serves it: JSON links, each naming its predecessor's
    /// SHA-512, and the leaf's `[count, tail hash]`.
    fn reset_chain(types: &[Option<Json>]) -> (Json, Json) {
        let mut prev: Option<String> = None;
        let mut links = Vec::new();
        for (i, typ) in types.iter().enumerate() {
            let mut link = serde_json::json!({
                "ctime": 1_500_000_000 + i, "merkle_root": {"seqno": 100 + i},
                "prev": {"public_seqno": 10 + i, "reset": prev}, "reset_seqno": i + 1, "uid": "u",
            });
            if let Some(t) = typ { link["type"] = t.clone(); }
            let s = link.to_string();
            prev = Some(hex::encode(sha512(s.as_bytes())));
            links.push(Json::String(s));
        }
        (serde_json::json!([types.len(), prev]), Json::Array(links))
    }

    #[test]
    fn reset_link_types_decode_as_in_go() {
        let s = |v: &str| Some(Json::from(v));
        let n = |v: i64| Some(Json::from(v));
        // The server's strings, Go's numeric aliases, and a missing field (a reset).
        for types in [vec![s("reset")], vec![s("reset"), n(1), None], vec![s("reset"), s("delete")], vec![n(1), n(2)]] {
            let (tail, chain) = reset_chain(&types);
            let resets = verify_reset_chain(&tail, &chain).unwrap();
            assert_eq!(resets.len(), types.len());
            let last = types.len() - 1;
            let deletes: Vec<bool> = types.iter().map(|t| *t == s("delete") || *t == n(2)).collect();
            assert_eq!(resets.iter().map(|r| r.delete).collect::<Vec<_>>(), deletes, "{types:?}");
            assert_eq!(resets[last].merkle_seqno, 100 + last as u64);
        }
        // Go's decoder refuses every other value.
        for bad in [n(0), n(3), n(-1), Some(Json::Null), s("Reset"), s("1"), Some(Json::from(1.5))] {
            let (tail, chain) = reset_chain(std::slice::from_ref(&bad));
            assert!(verify_reset_chain(&tail, &chain).is_err(), "{bad:?}");
        }
        // A delete still tombstones only as the last link.
        let (tail, chain) = reset_chain(&[s("delete"), s("reset")]);
        assert!(verify_reset_chain(&tail, &chain).is_err());
        // A link that is not the one hashed fails.
        let (tail, mut chain) = reset_chain(&[s("reset")]);
        chain[0] = Json::String(chain[0].as_str().unwrap().replace("\"reset\",\"uid", "\"delete\",\"uid"));
        assert!(chain[0].as_str().unwrap().contains("\"delete\""));
        assert!(verify_reset_chain(&tail, &chain).is_err());
        // Encodings Go would read differently are refused: escapes, other field-name case,
        // a predecessor that is not a hash.
        let relink = |from: &str, to: &str| {
            let (_, chain) = reset_chain(&[s("reset")]);
            let link = chain[0].as_str().unwrap().replace(from, to);
            assert_ne!(link, chain[0].as_str().unwrap());
            let tail = serde_json::json!([1, hex::encode(sha512(link.as_bytes()))]);
            verify_reset_chain(&tail, &Json::Array(vec![Json::String(link)]))
        };
        assert!(relink("\"type\":\"reset\"", "\"type\":\"\\u0072eset\"").is_err());
        assert!(relink("\"type\":\"reset\"", "\"Type\":\"delete\"").is_err());
        assert!(relink("\"reset\":null", "\"reset\":false").is_err());
        assert!(relink("\"reset\":null", "\"Reset\":null").is_err());
        assert!(relink("\"reset\":null", "\"reset\":\"n\\u0075ll\"").is_err());
        assert!(relink("\"reset\":null", "\"reset\":null,\"x\":1").is_ok());
        // A repeated field could hide a predecessor or a type; numbers must be integers.
        let hidden = format!("\"reset\":\"{}\"}},\"prev\":{{\"reset\":null", "ab".repeat(64));
        assert!(relink("\"reset\":null", &hidden).is_err());
        assert!(relink("\"type\":\"reset\"", "\"type\":\"delete\",\"type\":\"reset\"").is_err());
        assert!(relink("\"public_seqno\":10", "\"public_seqno\":\"42\"").is_err());
        assert!(relink("\"public_seqno\":10", "\"public_seqno\":-1").is_err());
        assert!(relink("\"ctime\":1500000000", "\"ctime\":1.5").is_err());
        assert!(relink("\"public_seqno\":10", "\"public_seqno\":null").is_ok());
        // The first link's predecessor may be the string "null", as Go reads it.
        let (_, chain) = reset_chain(&[s("reset")]);
        let first = chain[0].as_str().unwrap().replace("\"reset\":null", "\"reset\":\"null\"");
        let tail = serde_json::json!([1, hex::encode(sha512(first.as_bytes()))]);
        assert_eq!(verify_reset_chain(&tail, &Json::Array(vec![Json::String(first)])).unwrap().len(), 1);
    }

    /// A two-level tree: a root keyed by one hex digit, and leaf nodes below.
    fn node(typ: i64, tab: Json) -> String {
        serde_json::json!({"type": typ, "tab": tab}).to_string()
    }

    #[test]
    fn absence_needs_the_derived_child() {
        let id = "ab12";
        let leaf_a = node(NODE_TYPE_LEAF, serde_json::json!({"a999": [2, [], []]}));
        let leaf_hash = hex::encode(sha512(leaf_a.as_bytes()));
        let root = node(NODE_TYPE_INTERIOR, serde_json::json!({"a": leaf_hash, "c": leaf_hash}));
        let top = sha512(root.as_bytes()).to_vec();
        let step = |prefix: Option<&str>, val: &str| match prefix {
            Some(p) => serde_json::json!({"prefix": p, "node": {"val": val}}),
            None => serde_json::json!({"node": {"val": val}}),
        };
        // Present branch, absent id in the leaf node: absent.
        let path = Json::Array(vec![step(Some("a"), &root), step(None, &leaf_a)]);
        assert_eq!(verify_path_opt(&top, id, &path).unwrap(), None);
        // A longer server-chosen prefix that no child of this node could have: rejected.
        let path = Json::Array(vec![step(Some("ab1"), &root)]);
        assert!(verify_path_opt(&top, id, &path).is_err());
        // Stopping at an interior node that does hold the child: not absence.
        let path = Json::Array(vec![step(Some("a"), &root)]);
        assert!(verify_path_opt(&top, id, &path).is_err());
        // A real absence: no child "b" at the root.
        assert_eq!(
            verify_path_opt(&top, "b123", &Json::Array(vec![step(Some("b"), &root)])).unwrap(),
            None
        );
        // A leaf node holding keys outside its branch is malformed.
        let bad = node(NODE_TYPE_LEAF, serde_json::json!({"c999": [2, [], []]}));
        let r2 = node(NODE_TYPE_INTERIOR, serde_json::json!({"a": hex::encode(sha512(bad.as_bytes()))}));
        let path = Json::Array(vec![step(Some("a"), &r2), step(None, &bad)]);
        assert!(verify_path_opt(&sha512(r2.as_bytes()), id, &path).is_err());
    }

    #[test]
    fn skip_patterns() {
        assert_eq!(expected_root_skips(1), Vec::<u64>::new());
        assert_eq!(expected_root_skips(2), vec![1]);
        assert_eq!(expected_root_skips(5), vec![4, 3, 1]);
        assert_eq!(expected_root_skips(8), vec![7, 6, 4]);
        // Live: from the checkpoint to root 27934487.
        assert_eq!(
            expected_skip_sequence(5323658, 27934487),
            vec![
                11157271, 6962967, 5914391, 5390103, 5324567, 5324055, 5323799, 5323671, 5323663,
                5323659
            ]
        );
        assert_eq!(expected_skip_sequence(7, 8), Vec::<u64>::new());
        assert_eq!(expected_skip_sequence(1, 8), vec![4, 2]);
    }
}
