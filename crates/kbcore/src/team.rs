//! Teams (docs/protocol/teams.md): `team/get`, visible and hidden chain replay, per-team-key seeds
//! and application keys, for root teams (implicit or named) and subteams. A subteam's chain
//! starts with `team.subteam_head`; its parent's chain (loaded as a "subteam reader" when we are
//! not in the parent) must record the subteam (`team.new_subteam`), admins of ancestors act on
//! it as implicit admins (`body.team.admin` pointing into an ancestor's chain), and its full
//! name is the parent's name plus its own last part (Go's `calculateName`).
//!
//! Loading is split into an async fetch ([`load`], [`load_implicit`]) and pure verification
//! ([`verify_team`], [`check_merkle_leaf`], [`Team::open_keys`]) so the latter can be tested offline.
//!
//! Loads are anchored in the Merkle tree (docs/protocol/merkle.md §4.2): the visible tail is the
//! team leaf's, and the hidden chain must reach both the server's `last_hidden_seqno` and every
//! ratchet in the (anchored) visible chain, which pins the hidden links it points at.

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{
    DhKey, KID_TYPE_DH, KID_TYPE_ED25519, Kid, NaclSigInfo, SigningKey, b64_decode, secret32,
    secretbox_open, sha256, team_derive,
};
use crate::error::{Error, Result, decode_err};
use crate::merkle::{Merkle, TeamLeaf};
use crate::msgpack::{self, Value};
use crate::puk::PukRing;
use crate::user::{KeyStatus, LinkId, User, UserSource, verify_reverse_sig};
use crate::vault::ChainTail;
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const APP_CHAT: u64 = 2;
pub(crate) const IMPLICIT_PREFIX: &str = "__keybase_implicit_team__";
const SEQTYPE_PUBLIC: i64 = 1;
pub(crate) const SEQTYPE_SEMIPRIVATE: i64 = 3;
pub(crate) const SEQTYPE_TEAM_HIDDEN: i64 = 17;
const SIG3_PREFIX: &[u8] = b"Keybase-Sigchain-3\0";
const LINK_TYPE_ROTATE_KEY: i64 = 81;
pub(crate) const CTX_EDDSA: &[u8] = b"Keybase-Derived-Team-NaCl-EdDSA-1";
pub(crate) const CTX_DH: &[u8] = b"Keybase-Derived-Team-NaCl-DH-1";
const CTX_SECRETBOX: &[u8] = b"Keybase-Derived-Team-NaCl-SecretBox-1";
const CTX_CHAT: &[u8] = b"Keybase-Derived-Team-NaCl-Chat-1";
const CTX_SEEDCHECK: &[u8] = b"Keybase-Derived-Team-Seedcheck-1";

fn team_err(m: impl std::fmt::Display) -> Error {
    Error::Team(m.to_string())
}

/// Prefix an error with context, without nesting `team:` prefixes.
fn context(ctx: String) -> impl FnOnce(Error) -> Error {
    move |e| match e {
        Error::Team(m) => team_err(format!("{ctx}: {m}")),
        e => team_err(format!("{ctx}: {e}")),
    }
}

/// Team roles in privilege order (the protocol's numeric values are not ordered).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    None,
    RestrictedBot,
    Bot,
    Reader,
    Writer,
    Admin,
    Owner,
}

const ROLE_KEYS: [(&str, Role); 7] = [
    ("owner", Role::Owner),
    ("admin", Role::Admin),
    ("writer", Role::Writer),
    ("reader", Role::Reader),
    ("bot", Role::Bot),
    ("restricted_bot", Role::RestrictedBot),
    ("none", Role::None),
];

/// Public half of a per-team key as introduced by a visible or a hidden link.
#[derive(Clone, Debug)]
pub struct PtkPublic {
    pub generation: u32,
    pub sig_kid: Kid,
    pub enc_kid: Kid,
    /// Seqno of the introducing link (in the hidden chain if `hidden`).
    pub seqno: u64,
    pub hidden: bool,
    /// Hidden links commit to `sha256(check(g))` (teams.md §2.6 "Seed check").
    seed_check: Option<[u8; 32]>,
}

/// A restricted bot's settings (`keybase1.TeamBotSettings`): which messages are keyed for it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BotSettings {
    /// `!`-commands it advertises.
    pub cmds: bool,
    /// `@`-mentions of it.
    pub mentions: bool,
    /// Case-insensitive regular expressions (Go syntax).
    pub triggers: Vec<String>,
    /// Conversation ids (hex) it may use; empty means all.
    pub convs: Vec<String>,
}

impl BotSettings {
    /// `ConvIDAllowed`.
    pub fn conv_allowed(&self, conv_hex: &str) -> bool {
        self.convs.is_empty() || self.convs.iter().any(|c| c == conv_hex)
    }
}

/// A pending invite (only what implicit-team display names need).
#[derive(Clone, Debug)]
pub struct Invite {
    pub role: Role,
    pub typ: String,
    pub name: String,
}

/// A verified team.
#[derive(Debug, Default)]
pub struct Team {
    pub id: String,
    /// Chain name (`__keybase_implicit_team__...` for implicit teams).
    pub name: String,
    pub implicit: bool,
    pub public: bool,
    /// Current role per user version `uid%eldest_seqno` (members only, no `None`).
    pub members: BTreeMap<String, Role>,
    /// Active invites by id.
    pub invites: BTreeMap<String, Invite>,
    /// What each restricted bot member (by UV) receives (`team.bot_settings` links; Go's
    /// `TeamSigChainState.Bots`): dropped when the bot's role changes.
    pub bot_settings: BTreeMap<String, BotSettings>,
    pub ptks: BTreeMap<u32, PtkPublic>,
    /// Link ids of the visible chain, index = seqno - 1.
    pub links: Vec<LinkId>,
    /// Link ids of the hidden chain, index = seqno - 1.
    pub hidden_links: Vec<LinkId>,
    /// Number of leading visible/hidden links up to the last signature-authenticated one: trailing
    /// stubs (and unauthenticated hidden links) are not part of the tail we vouch for.
    signed_len: usize,
    hidden_signed_len: usize,
    /// The chain has made a subteam (`team.new_subteam`, stubbed or not): admins of this team
    /// are implicit admins of its descendants, whose keys we do not box, so admin/owner grants
    /// are refused.
    pub has_subteams: bool,
    /// Anyone may join (`team.settings` open): no box audit.
    pub open: bool,
    /// A subteam's parent (from `team.subteam_head`, checked against the parent's chain).
    pub parent_id: Option<String>,
    /// A subteam's verified ancestors, parent first (loaded as subteam readers when we are not
    /// in them: membership only, no keys).
    pub ancestors: Vec<Arc<Team>>,
    /// Loaded through a descendant (`subteam_reader`): no keys, hidden chain not served.
    pub subteam_reader: bool,
    /// Name history: (seqno, last part of the name) (Go's `NameLog`).
    name_log: Vec<(u64, String)>,
    /// First part and number of parts of the name (`RootAncestor`, `NameDepth`).
    root_ancestor: String,
    name_depth: usize,
    /// Subteams this chain names (unstubbed `new_subteam` / `rename_subteam` /
    /// `delete_subteam`): id -> (seqno, full name or `None` once deleted) (`SubteamLog`).
    pub subteam_log: BTreeMap<String, Vec<(u64, Option<String>)>>,
    /// Child halves of parent-child operations (`subteam_head`, `rename_up_pointer`):
    /// (parent seqno, name). Each must be recorded in the parent's subteam log.
    parent_ops: Vec<(u64, String)>,
    /// The Merkle root each signed visible link claims (`body.merkle_root`), by seqno.
    pub merkle_roots: BTreeMap<u64, MerkleRef>,
    /// The Merkle root each signed hidden link claims, by hidden seqno.
    pub hidden_merkle_roots: BTreeMap<u64, MerkleRef>,
    /// Ordering proofs the load must still check against the Merkle tree: links signed by
    /// implicit admins who were demoted in the ancestor afterwards.
    pub(crate) proofs: Vec<HappensBefore>,
    /// The Merkle root seqno the load checked the chain tail against (0: not anchored, e.g.
    /// built offline). Audits probe up to it.
    pub merkle_seqno: u64,
    /// Verified usernames of the users loaded for this team (signers, implicit-team members).
    pub usernames: BTreeMap<String, String>,
    /// Hidden chain links pinned by ratchets in visible links: seqno -> link id.
    pub ratchets: BTreeMap<u64, LinkId>,
    /// Hidden seqno -> the first visible link (seqno) whose ratchet pins it.
    ratchet_links: BTreeMap<u64, u64>,
    /// Unblinded ratchets from `ratchet_blinding_keys`: ratchet -> (hidden seqno, link id).
    unblind: HashMap<[u8; 32], (u64, LinkId)>,
    /// Role history per UV: (seqno, role) points in chain order.
    log: HashMap<String, Vec<(u64, Role)>>,
    seeds: BTreeMap<u32, Zeroizing<[u8; 32]>>,
    chat_keys: BTreeMap<u32, Zeroizing<[u8; 32]>>,
    /// KBFS TLF ids associated with the team (`team.kbfs` links, `kbfs.tlf.id`): the TLFs of
    /// conversations upgraded from KBFS (`IMPTEAMUPGRADE`).
    pub kbfs_tlf_ids: BTreeSet<String>,
    /// Signed facts about the legacy KBFS keys stored with the team, per application
    /// (`kbfs.legacy_tlf_upgrade`; Go's `TlfLegacyUpgrade`).
    legacy_upgrades: BTreeMap<u64, LegacyUpgrade>,
    /// The legacy KBFS chat keys by KBFS key generation (Go's `TlfCryptKeys[CHAT]`).
    kbfs_chat_keys: BTreeMap<i64, Zeroizing<[u8; 32]>>,
}

/// A Merkle root as a chain link names it: `{seqno, ctime, hash_meta}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerkleRef {
    pub seqno: u64,
    pub hash_meta: [u8; 32],
}

/// "Team `team`'s chain had reached `seqno` (link `link`) by Merkle root `root`" (Go's
/// happens-before proofs, `teams/proofs.go`): a link signed by an implicit admin must predate
/// their demotion in the ancestor, whose link names `root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HappensBefore {
    pub team: String,
    pub seqno: u64,
    pub link: LinkId,
    pub root: MerkleRef,
}

/// Where an admin link's signer claims admin power (`body.team.admin`).
enum AdminAt {
    /// This team's chain, at a seqno.
    Own(u64),
    /// An ancestor (index into `ancestors`) at a seqno: an implicit admin.
    Ancestor(usize, u64),
}

/// `TeamLegacyTLFUpgradeChainInfo`.
#[derive(Clone, Debug)]
struct LegacyUpgrade {
    /// Hex SHA-256 of the base64 encrypted keyset.
    keyset_hash: String,
    team_generation: u32,
    legacy_generation: i64,
}

impl Team {
    fn is_subteam_id(&self) -> bool {
        matches!(self.id.get(30..), Some("25" | "2f"))
    }
    pub fn latest_generation(&self) -> u32 {
        self.ptks.keys().next_back().copied().unwrap_or(0)
    }
    /// Role of a UV just after visible link `seqno`.
    pub fn role_at(&self, uv: &str, seqno: u64) -> Role {
        self.log
            .get(uv)
            .and_then(|l| l.iter().rev().find(|(s, _)| *s <= seqno))
            .map_or(Role::None, |(_, r)| *r)
    }
    pub fn role(&self, uv: &str) -> Role {
        self.members.get(uv).copied().unwrap_or(Role::None)
    }
    pub fn is_subteam(&self) -> bool {
        self.parent_id.is_some()
    }
    /// `assertBecameAdminAt`: the UV's role changed to admin or owner exactly at `seqno`.
    /// Returns the seqno of a later demotion below admin, if any.
    fn became_admin_at(&self, uv: &str, seqno: u64) -> Result<Option<u64>> {
        let points = self.log.get(uv).map(Vec::as_slice).unwrap_or_default();
        let i = points
            .iter()
            .rposition(|(s, _)| *s == seqno)
            .filter(|&i| points[i].1 >= Role::Admin)
            .ok_or_else(|| {
                team_err(format!(
                    "{uv} did not become an admin of {} at seqno {seqno}",
                    self.id
                ))
            })?;
        Ok(points[i + 1..]
            .iter()
            .find(|(_, r)| *r < Role::Admin)
            .map(|(s, _)| *s))
    }
    /// Admins and owners of the ancestors (a subteam's implicit admins, Go's `ImplicitAdmins`),
    /// with the ancestor and the seqno of their latest promotion there.
    pub fn implicit_admins(&self) -> Vec<(String, &Team, u64)> {
        let mut out: Vec<(String, &Team, u64)> = Vec::new();
        for a in &self.ancestors {
            for (uv, role) in &a.members {
                if *role >= Role::Admin && !out.iter().any(|(u, _, _)| u == uv) {
                    let at = a.last_role_change(uv).map_or(0, |(s, _)| s);
                    out.push((uv.clone(), a, at));
                }
            }
        }
        out
    }
    /// Current subteams named in this chain (not deleted), by full name.
    pub fn subteams(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .subteam_log
            .iter()
            .filter_map(|(id, log)| Some((id.clone(), log.last()?.1.clone()?)))
            .collect();
        out.sort_by(|a, b| a.1.cmp(&b.1));
        out
    }
    /// The last part of the name at visible seqno `seqno`.
    fn last_part_at(&self, seqno: u64) -> &str {
        self.name_log
            .iter()
            .take_while(|(s, _)| *s <= seqno)
            .last()
            .map_or("", |(_, p)| p.as_str())
    }
    /// `uid` (any incarnation) is currently a bot or restricted bot member (the official
    /// client's "bot" label: `authorRoleInTeam === 'bot' || 'restrictedbot'`).
    pub fn is_bot(&self, uid: &str) -> bool {
        self.members
            .iter()
            .any(|(uv, r)| uv_uid(uv) == uid && matches!(r, Role::Bot | Role::RestrictedBot))
    }
    /// A legacy KBFS chat key of a team upgraded from a KBFS TLF (`KBFSCryptKeys`), by KBFS
    /// key generation.
    pub fn kbfs_chat_key(&self, generation: u32) -> Result<&[u8; 32]> {
        self.kbfs_chat_keys
            .get(&i64::from(generation))
            .map(|k| &**k)
            .ok_or_else(|| {
                team_err(format!(
                    "{}: no KBFS chat key for generation {generation}",
                    self.id
                ))
            })
    }
    /// The CHAT application key of a generation (seed-derived secret XOR reader key mask).
    pub fn chat_key(&self, generation: u32) -> Result<&[u8; 32]> {
        self.chat_keys
            .get(&generation)
            .map(|k| &**k)
            .ok_or_else(|| {
                team_err(format!(
                    "{}: no chat key for generation {generation}",
                    self.id
                ))
            })
    }
    pub fn has_keys(&self) -> bool {
        !self.seeds.is_empty()
    }
    /// The verified per-team-key seed of a generation (only after [`Team::open_keys`]).
    pub(crate) fn seed(&self, generation: u32) -> Option<&Zeroizing<[u8; 32]>> {
        self.seeds.get(&generation)
    }
    /// The last role change of a UV: (visible seqno, role) (`GetUserLogPoint`).
    pub fn last_role_change(&self, uv: &str) -> Option<(u64, Role)> {
        self.log.get(uv).and_then(|l| l.last()).copied()
    }
    /// The signing key of the latest per-team key (`team.SigningKey`; signs team EK statements).
    pub fn signing_key(&self) -> Result<SigningKey> {
        let g = self.latest_generation();
        let seed = self
            .seed(g)
            .ok_or_else(|| team_err(format!("{}: no key seed for generation {g}", self.id)))?;
        Ok(SigningKey::from_seed(&team_derive(seed, CTX_EDDSA)))
    }
    pub fn genesis(&self) -> Option<&LinkId> {
        self.links.first()
    }
    /// The last signature-authenticated visible link (what may be pinned as a TOFU tail).
    pub fn tail(&self) -> Option<ChainTail> {
        tail_of(&self.links[..self.signed_len])
    }
    pub fn hidden_tail(&self) -> Option<ChainTail> {
        tail_of(&self.hidden_links[..self.hidden_signed_len])
    }

    /// TOFU check against pinned values (vault `team_pins` / `tails`): the genesis link must be the
    /// pinned one, and the chains must still contain the pinned tails (no rollback, no fork).
    pub fn check_pins(
        &self,
        genesis: Option<&str>,
        tail: Option<&ChainTail>,
        hidden: Option<&ChainTail>,
    ) -> Result<()> {
        if let Some(g) = genesis
            && self.genesis().map(hex::encode).as_deref() != Some(g)
        {
            return Err(Error::PinMismatch(format!(
                "team {}: genesis link changed",
                self.id
            )));
        }
        for (what, pin, links) in [
            ("chain", tail, &self.links),
            ("hidden chain", hidden, &self.hidden_links),
        ] {
            if let Some(p) = pin {
                let have = (p.seqno as usize).checked_sub(1).and_then(|i| links.get(i));
                if have.map(hex::encode).as_deref() != Some(p.hash.as_str()) {
                    return Err(Error::PinMismatch(format!(
                        "team {}: {what} rolled back or forked at seqno {}",
                        self.id, p.seqno
                    )));
                }
            }
        }
        Ok(())
    }

    /// Who a new key generation must be boxed for after removing `removing` (`rotateBoxes`,
    /// `teams/teams.go:1992-2030`): every remaining member except restricted bots, each with the
    /// per-user key of a fresh, Merkle-anchored load of their current incarnation
    /// ([`crate::user::box_recipient`]); members that load shows verifiably reset are left out
    /// (Go's `AddRemainingRecipients`). `users` maps uid -> such a load. This is the check the
    /// PTK rotation write path runs before boxing anything (docs/protocol/merkle.md §4.4).
    pub fn box_recipients(
        &self,
        removing: &BTreeSet<String>,
        users: &HashMap<String, User>,
    ) -> Result<BTreeMap<String, crate::user::PukPublic>> {
        let mut out = BTreeMap::new();
        for (uv, role) in &self.members {
            if *role < Role::Bot || removing.contains(uv) {
                continue;
            }
            let u = users
                .get(uv_uid(uv))
                .ok_or_else(|| team_err(format!("recipient {uv} not loaded")))?;
            // A member whose account was verifiably reset gets no box (Go skips them).
            if let Some(k) = crate::user::box_recipient_unless_reset(u, uv)? {
                out.insert(uv.clone(), k.clone());
            }
        }
        Ok(out)
    }

    /// Display name of an implicit team computed from the chain (teams.md §4.2): owners (and owner
    /// invites) are writers, readers (and reader invites) readers; sorted, comma-joined.
    pub fn implicit_display_name(&self) -> Result<String> {
        let (mut writers, mut readers) = (BTreeSet::new(), BTreeSet::new());
        let name_of = |uid: &str| {
            self.usernames
                .get(uid)
                .cloned()
                .ok_or_else(|| team_err(format!("no verified username for member {uid}")))
        };
        for (uv, role) in &self.members {
            let set = match role {
                Role::Owner => &mut writers,
                Role::Reader => &mut readers,
                _ => continue, // bots are not part of the name
            };
            set.insert(name_of(uv_uid(uv))?);
        }
        for inv in self.invites.values() {
            let set = match inv.role {
                Role::Owner => &mut writers,
                Role::Reader => &mut readers,
                r => return Err(team_err(format!("implicit team invite with role {r:?}"))),
            };
            set.insert(match inv.typ.as_str() {
                "keybase" => name_of(uv_uid(&inv.name))?,
                "email" => format!("[{}]@email", inv.name),
                t => format!("{}@{t}", inv.name),
            });
        }
        for w in &writers {
            readers.remove(w);
        }
        Ok(format_display_name(&writers, &readers))
    }

    /// Open the PTK seeds with our per-user keys, walk `prevs`, check every seed against the chain
    /// (signing/encryption KIDs, hidden seed checks), and derive the CHAT keys with the reader key
    /// masks (teams.md §3).
    pub fn open_keys(&mut self, raw: &Json, me: &User, puks: &PukRing) -> Result<()> {
        let latest = self.latest_generation();
        let b = &raw["box"];
        if b.is_null() {
            return Err(team_err(format!("{}: no key box for us", self.id)));
        }
        if ju64(&b["generation"]) != Some(latest as u64) {
            return Err(team_err(format!(
                "box generation {} is not the latest chain generation {latest}",
                b["generation"]
            )));
        }
        let puk_seqno = ju64(&b["per_user_key_seqno"])
            .ok_or_else(|| team_err("box without per_user_key_seqno"))?;
        let puk_gen = me
            .puks
            .values()
            .find(|p| p.seqno == puk_seqno)
            .ok_or_else(|| team_err(format!("box for unknown PUK at seqno {puk_seqno}")))?
            .generation;
        let puk = puks
            .get(puk_gen)
            .ok_or_else(|| team_err(format!("no secret for PUK generation {puk_gen}")))?;
        let sender = Kid::from_hex(jstr(b, "sender_kid")?)?
            .nacl_public(KID_TYPE_DH)
            .ok_or_else(|| team_err("box sender is not a DH key"))?;
        let nonce: [u8; 24] = b64_decode(jstr(b, "nonce")?)?
            .try_into()
            .map_err(|_| team_err("box nonce is not 24 bytes"))?;
        let opened = puk
            .dh
            .box_open(&sender, &nonce, &b64_decode(jstr(b, "ctext")?)?)?;
        let mut seed = secret32(&opened).ok_or_else(|| team_err("team seed is not 32 bytes"))?;

        let mut seeds = BTreeMap::new();
        for g in (1..=latest).rev() {
            if g < latest {
                let p = raw["prevs"][(g + 1).to_string()]
                    .as_str()
                    .ok_or_else(|| team_err(format!("missing prev for generation {g}")))?;
                let v = msgpack::decode(&b64_decode(p)?)?;
                let a = v
                    .as_array()
                    .filter(|a| a.len() == 3 && a[0].as_u64() == Some(1))
                    .ok_or_else(|| team_err("prev is not [1, nonce, sealed]"))?;
                let key = team_derive(&seed, CTX_SECRETBOX);
                let opened =
                    secretbox_open(&key, &msgpack::as_array(&a[1])?, &msgpack::as_bytes(&a[2])?)?;
                seed = secret32(&opened).ok_or_else(|| team_err("prev seed is not 32 bytes"))?;
            }
            if seed.iter().all(|&x| x == 0) {
                return Err(team_err("zero team seed"));
            }
            let ptk = &self.ptks[&g];
            let sig_kid = SigningKey::from_seed(&team_derive(&seed, CTX_EDDSA)).kid();
            let enc_kid = DhKey::from_secret(&team_derive(&seed, CTX_DH)).kid();
            if sig_kid != ptk.sig_kid || enc_kid != ptk.enc_kid {
                return Err(team_err(format!(
                    "seed for generation {g} does not match the chain"
                )));
            }
            seeds.insert(g, seed.clone());
        }

        // Seed checks: check(0) = ctx || 0 || team id; check(g) = HMAC-SHA512(seed_g, check(g-1))[..32].
        let mut check = Zeroizing::new(
            [
                CTX_SEEDCHECK,
                b"\0",
                &hex::decode(&self.id).map_err(decode_err)?,
            ]
            .concat(),
        );
        for (g, s) in &seeds {
            check = Zeroizing::new(team_derive(s, &check).to_vec());
            if let Some(want) = self.ptks[g].seed_check
                && sha256(&check) != want
            {
                return Err(team_err(format!("seed check failed for generation {g}")));
            }
        }

        let mut chat_keys = BTreeMap::new();
        for m in raw["reader_key_masks"].as_array().into_iter().flatten() {
            if ju64(&m["application"]) != Some(APP_CHAT) {
                continue;
            }
            let g =
                ju64(&m["generation"]).ok_or_else(|| team_err("mask without generation"))? as u32;
            let mask = b64_decode(jstr(m, "mask")?)?;
            let (Some(seed), Ok(mask)) = (seeds.get(&g), <[u8; 32]>::try_from(mask.as_slice()))
            else {
                return Err(team_err(format!("bad reader key mask for generation {g}")));
            };
            let mut k = team_derive(seed, CTX_CHAT);
            k.iter_mut().zip(mask).for_each(|(a, b)| *a ^= b);
            chat_keys.insert(g, k);
        }
        // Implicit admins of a subteam get its seeds (to manage it) but no reader key masks
        // (`checkReaderKeyMaskCoverage`): they cannot read its chats.
        let my_uv = format!("{}%{}", me.uid, me.subchain_start);
        let implicit_admin_only = !self.members.contains_key(&my_uv)
            && self.implicit_admins().iter().any(|(uv, _, _)| *uv == my_uv);
        if !chat_keys.contains_key(&latest) && !implicit_admin_only {
            return Err(team_err(format!(
                "no chat reader key mask for generation {latest}"
            )));
        }
        self.seeds = seeds;
        self.chat_keys = chat_keys;
        self.kbfs_chat_keys = self.open_kbfs_keys(&raw["legacy_tlf_upgrade"])?;
        Ok(())
    }

    /// The legacy KBFS chat keys stored with a team upgraded from KBFS (`addKBFSCryptKeys`,
    /// `unboxKBFSCryptKeys`): the server's `legacy_tlf_upgrade` keyset must hash to the one the
    /// chain signed, opens with the team's chat key at the chain's team generation, and ends at
    /// the chain's legacy generation. Other applications' keysets are not used and not opened.
    fn open_kbfs_keys(&self, upgrades: &Json) -> Result<BTreeMap<i64, Zeroizing<[u8; 32]>>> {
        let mut out = BTreeMap::new();
        for u in upgrades.as_array().into_iter().flatten() {
            if ju64(&u["app_type"]) != Some(APP_CHAT) {
                continue;
            }
            let chain = self
                .legacy_upgrades
                .get(&APP_CHAT)
                .ok_or_else(|| team_err("legacy TLF upgrade without a chain link"))?;
            if ju64(&u["team_generation"]) != Some(u64::from(chain.team_generation)) {
                return Err(team_err("legacy TLF upgrade team generation mismatch"));
            }
            let keyset = jstr(u, "encrypted_keyset")?;
            out = open_kbfs_keyset(
                keyset,
                &chain.keyset_hash,
                self.chat_key(chain.team_generation)?,
                chain.legacy_generation,
            )?;
        }
        Ok(out)
    }
}

/// Open a `TeamEncryptedKBFSKeyset` (base64 msgpack `{v: 1, e, n}`, secretbox under the team's
/// application key) whose base64 string hashes to `hash`: the KBFS `CryptKey`s
/// (`[{KeyGeneration, Key}]`), the last one at `legacy_generation`.
pub(crate) fn open_kbfs_keyset(
    keyset: &str,
    hash: &str,
    key: &[u8; 32],
    legacy_generation: i64,
) -> Result<BTreeMap<i64, Zeroizing<[u8; 32]>>> {
    if hex::encode(sha256(keyset.as_bytes())) != hash {
        return Err(team_err(
            "encrypted TLF upgrade does not match sigchain hash",
        ));
    }
    let rec = msgpack::decode(&b64_decode(keyset)?)?;
    let nonce: [u8; 24] = msgpack::as_array(msgpack::req(&rec, "n")?)?;
    let plain = secretbox_open(key, &nonce, &msgpack::as_bytes(msgpack::req(&rec, "e")?)?)?;
    let keys = msgpack::decode(&plain)?;
    let mut out = BTreeMap::new();
    let mut last = None;
    for k in keys
        .as_array()
        .ok_or_else(|| team_err("KBFS keyset is not a list"))?
    {
        let g = msgpack::req(k, "KeyGeneration")?
            .as_i64()
            .ok_or_else(|| team_err("bad KBFS key generation"))?;
        let key: [u8; 32] = msgpack::as_array(msgpack::req(k, "Key")?)?;
        out.insert(g, Zeroizing::new(key));
        last = Some(g);
    }
    if last != Some(legacy_generation) {
        return Err(team_err(format!(
            "legacy tlf upgrade legacy generation mismatch: {legacy_generation} != {last:?}"
        )));
    }
    Ok(out)
}

#[cfg(test)]
impl Team {
    pub(crate) fn add_test_key_generation(&mut self, generation: u32) {
        self.ptks.insert(generation, PtkPublic {
            generation,
            sig_kid: SigningKey::from_seed(&[31; 32]).kid(),
            enc_kid: DhKey::from_secret(&[32; 32]).kid(),
            seqno: 1,
            hidden: false,
            seed_check: None,
        });
    }

    pub(crate) fn set_test_role(&mut self, uv: &str, role: Role, seqno: u64) {
        set_role(self, uv, role, seqno);
    }

    /// An implicit private team with the given chat keys, legacy KBFS chat keys and KBFS TLFs.
    pub(crate) fn with_test_keys(
        id: &str,
        chat: &[(u32, [u8; 32])],
        kbfs: &[(i64, [u8; 32])],
        tlfs: &[String],
    ) -> Team {
        Team {
            id: id.into(),
            implicit: true,
            chat_keys: chat.iter().map(|(g, k)| (*g, Zeroizing::new(*k))).collect(),
            kbfs_chat_keys: kbfs.iter().map(|(g, k)| (*g, Zeroizing::new(*k))).collect(),
            kbfs_tlf_ids: tlfs.iter().cloned().collect(),
            ..Default::default()
        }
    }
}

fn tail_of(links: &[LinkId]) -> Option<ChainTail> {
    links.last().map(|h| ChainTail {
        seqno: links.len() as u64,
        hash: hex::encode(h),
    })
}

fn uv_uid(uv: &str) -> &str {
    uv.split('%').next().unwrap_or(uv)
}

fn format_display_name(writers: &BTreeSet<String>, readers: &BTreeSet<String>) -> String {
    let join = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(",");
    let mut out = join(writers);
    if !readers.is_empty() {
        out = format!("{out}#{}", join(readers));
    }
    out
}

/// Normalize a requested implicit-team display name (`a,b#c`): lowercase, sorted, deduplicated.
/// Conflict suffixes are not supported.
pub fn normalize_display_name(name: &str) -> Result<String> {
    let name = name.trim().to_lowercase();
    if name.contains(' ') {
        return Err(team_err("conflicted implicit teams are not supported"));
    }
    let mut parts = name.split('#');
    let set = |p: Option<&str>| -> BTreeSet<String> {
        p.unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    };
    let writers = set(parts.next());
    let mut readers = set(parts.next());
    if writers.is_empty() || parts.next().is_some() {
        return Err(team_err(format!("bad implicit team name {name:?}")));
    }
    readers.retain(|r| !writers.contains(r));
    Ok(format_display_name(&writers, &readers))
}

/// Root team id from its name: `sha256(lowercase(name))[..15] || 0x24 (private) | 0x2e (public)`.
pub fn root_team_id(name: &str, public: bool) -> String {
    let h = sha256(name.to_lowercase().as_bytes());
    format!(
        "{}{}",
        hex::encode(&h[..15]),
        if public { "2e" } else { "24" }
    )
}

fn ju64(v: &Json) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

fn jstr<'a>(j: &'a Json, k: &str) -> Result<&'a str> {
    j[k].as_str()
        .ok_or_else(|| team_err(format!("missing string field {k:?}")))
}

fn parse_uv(s: &str) -> Result<String> {
    let (uid, e) = s.split_once('%').unwrap_or((s, "1"));
    if hex::decode(uid).map(|b| b.len()) != Ok(16) || e.parse::<u64>().is_err() {
        return Err(team_err(format!("bad user version {s:?}")));
    }
    Ok(format!("{uid}%{e}"))
}

// ---------------------------------------------------------------------------------------------
// Loading

/// How often a load is retried when `team/get` is ahead of the Merkle leaf ("green links").
const GREEN_LINK_RETRIES: usize = 2;

/// `team/get` with all lows at 0. `read_subteam` asks for the chain as a member of that
/// descendant sees it (Go's `read_subteam_id`).
async fn fetch_raw(api: &Api, id: &str, public: bool, read_subteam: Option<&str>) -> Result<Json> {
    let mut args = vec![
        ("id", id),
        ("public", if public { "1" } else { "0" }),
        ("low", "0"),
        ("per_team_key_low", "0"),
        ("hidden_low", "0"),
    ];
    if let Some(r) = read_subteam {
        args.push(("read_subteam_id", r));
    }
    api.get_json(
        "team/get",
        &args,
        if public {
            Auth::Optional
        } else {
            Auth::Required
        },
        &[SC_OK],
    )
    .await
}

/// A public team's id ends in `0x2e` (root) or `0x2f` (subteam).
pub fn is_public_team_id(id: &str) -> bool {
    matches!(id.get(30..), Some("2e" | "2f"))
}

/// The team a KBFS TLF was upgraded to (`team/id`, Go's `tlfIDToTeamID`). Server data: the
/// team's chain must list the TLF (`kbfs.tlf.id`) before it is used for the TLF.
pub async fn team_id_of_tlf(api: &Api, tlfid: &[u8]) -> Result<String> {
    let r = api
        .get_json(
            "team/id",
            &[("tlf_id", hex::encode(tlfid).as_str())],
            Auth::Required,
            &[SC_OK],
        )
        .await?;
    let id = jstr(&r, "team_id")?.to_lowercase();
    if id.len() != 32 || hex::decode(&id).is_err() {
        return Err(team_err("bad team id for TLF"));
    }
    Ok(id)
}

/// Fetch, verify and (if we are a member with keys) unlock a team, anchored in the Merkle tree:
/// the leaf is looked up first, and a `team/get` reply ahead of it is retried (Go's green links).
/// `users` loads the signers and members (applying the vault's TOFU pins). A subteam's
/// ancestors are loaded (and anchored) first, as its member sees them.
pub async fn load(
    api: &Api,
    merkle: &Merkle,
    id: &str,
    me: Option<(&User, &PukRing)>,
    users: &impl UserSource,
) -> Result<Team> {
    load_in(api, merkle, id, me, users, None).await
}

/// The parent id a subteam's (unverified) first link names; checked by [`verify_team_in`].
fn claimed_parent(raw: &Json) -> Option<String> {
    let l = raw["chain"].as_array()?.first()?;
    let p: Json = serde_json::from_str(l["payload_json"].as_str()?).ok()?;
    p["body"]["team"]["parent"]["id"]
        .as_str()
        .map(str::to_lowercase)
}

/// [`load`], or (with `read_subteam`, the descendant we load for) an ancestor's chain without
/// keys. Ancestors are at most a few levels deep; each is loaded once per load.
fn load_in<'a, U>(
    api: &'a Api,
    merkle: &'a Merkle,
    id: &'a str,
    me: Option<(&'a User, &'a PukRing)>,
    users: &'a U,
    read_subteam: Option<&'a str>,
) -> futures_util::future::BoxFuture<'a, Result<Team>>
where
    U: UserSource,
{
    Box::pin(async move {
        let public = is_public_team_id(id);
        let mut attempt = 0;
        let (raw, leaf) = loop {
            let leaf = merkle.lookup_team(api, id, public).await?;
            let raw = fetch_raw(api, id, public, read_subteam).await?;
            let served = raw["chain"].as_array().map_or(0, Vec::len) as u64;
            if served > leaf.tail.map_or(0, |t| t.seqno) && attempt < GREEN_LINK_RETRIES {
                attempt += 1;
                merkle.expire();
                continue;
            }
            break (raw, leaf);
        };
        let reader = raw["subteam_reader"].as_bool().unwrap_or(false);
        if reader && read_subteam.is_none() {
            return Err(team_err(format!("{id}: unexpected subteam reader reply")));
        }
        let mut ancestors = Vec::new();
        if matches!(id.get(30..), Some("25" | "2f")) {
            let parent = claimed_parent(&raw)
                .ok_or_else(|| team_err(format!("{id}: subteam without a parent")))?;
            if parent == id {
                return Err(team_err(format!("{id} is its own parent")));
            }
            let p = load_in(
                api,
                merkle,
                &parent,
                None,
                users,
                Some(read_subteam.unwrap_or(id)),
            )
            .await
            .map_err(context(format!("{id}: parent {parent}")))?;
            if p.ancestors.iter().any(|a| a.id == id) {
                return Err(team_err(format!("{id}: cycle in the team tree")));
            }
            ancestors.push(Arc::new(p));
            let up = ancestors[0].ancestors.clone();
            ancestors.extend(up);
        }
        let mut loaded = HashMap::new();
        if let Some((u, _)) = me {
            loaded.insert(u.uid.clone(), u.clone());
        }
        let need: Vec<String> = needed_uids(&raw)?
            .into_iter()
            .filter(|u| !loaded.contains_key(u))
            .collect();
        let got =
            futures_util::future::try_join_all(need.iter().map(|uid| users.user(uid))).await?;
        loaded.extend(got.into_iter().map(|u| (u.uid.clone(), u)));
        let mut team = verify_team_in(&raw, id, public, &loaded, &ancestors)?;
        check_merkle_leaf(&team, &leaf, api.session().is_some() && !reader)?;
        team.merkle_seqno = leaf.root_seqno;
        // Links by implicit admins who were later demoted in the ancestor must predate the
        // demotion (Go's happens-before proofs).
        for p in std::mem::take(&mut team.proofs) {
            check_happens_before(api, merkle, &team, &p).await?;
        }
        // A public team may have no secrets for us (Go's `addSecrets` condition); its chat uses
        // the zero key anyway. A subteam's implicit admins get its seeds, not its chat keys.
        if read_subteam.is_none()
            && let Some((u, puks)) = me
        {
            let uv = format!("{}%{}", u.uid, u.subchain_start);
            let implicit_admin = team.implicit_admins().iter().any(|(a, _, _)| *a == uv);
            if (team.members.contains_key(&uv) || (implicit_admin && !raw["box"].is_null()))
                && !(team.public && raw["box"].is_null())
            {
                team.open_keys(&raw, u, puks)?;
            }
        }
        Ok(team)
    })
}

/// Check that `p.team`'s chain had reached `p.seqno` (with link `p.link`) by Merkle root
/// `p.root` (`proof.check`): the team's leaf at that historical root (bumped to the
/// checkpoint for older roots, as Go does) must be at or past the seqno, and name a link of
/// the chain we verified.
async fn check_happens_before(
    api: &Api,
    merkle: &Merkle,
    t: &Team,
    p: &HappensBefore,
) -> Result<()> {
    let leaf = merkle
        .lookup_leaf_at(api, &p.team, crate::merkle::At::Root(p.root))
        .await?;
    let tail = (if t.public { leaf.public } else { leaf.private }).ok_or_else(|| {
        team_err(format!(
            "{}: not in the Merkle tree at root {}",
            p.team, p.root.seqno
        ))
    })?;
    let ours = (tail.seqno as usize)
        .checked_sub(1)
        .and_then(|i| t.links.get(i));
    if tail.seqno < p.seqno
        || ours != Some(&tail.link_id)
        || t.links.get(p.seqno as usize - 1) != Some(&p.link)
    {
        return Err(team_err(format!(
            "{}: link {} by an implicit admin is not proven to predate their demotion",
            p.team, p.seqno
        )));
    }
    Ok(())
}

/// Check a verified team against its Merkle leaf (docs/protocol/merkle.md §4.2): the visible
/// chain ends exactly at the leaf's tail (nothing hidden, no fork, no green links), and the hidden
/// chain reaches the server's `last_hidden_seqno`. With a session the server must state that
/// (`HiddenChainDataMissingError`); it is not committed in the tree, ratchets are what anchor it.
pub fn check_merkle_leaf(t: &Team, leaf: &TeamLeaf, need_hidden_state: bool) -> Result<()> {
    // A subteam reader is not served the hidden chain.
    let leaf = &TeamLeaf {
        last_hidden_seqno: leaf.last_hidden_seqno.filter(|_| !t.subteam_reader),
        ..leaf.clone()
    };
    let tail = leaf
        .tail
        .ok_or_else(|| Error::Merkle(format!("team {} is not in the Merkle tree", t.id)))?;
    if t.links.len() as u64 != tail.seqno || t.links.last() != Some(&tail.link_id) {
        return Err(Error::Merkle(format!(
            "team {}: chain ends at seqno {}, the Merkle tree has {} (hidden links or a fork)",
            t.id,
            t.links.len(),
            tail.seqno
        )));
    }
    match leaf.last_hidden_seqno {
        Some(h) if (t.hidden_links.len() as u64) < h => Err(Error::Merkle(format!(
            "team {}: server withholds hidden links ({} served, {h} promised)",
            t.id,
            t.hidden_links.len()
        ))),
        None if need_hidden_state => Err(Error::Merkle(format!(
            "team {}: server sent no hidden chain state",
            t.id
        ))),
        _ => Ok(()),
    }
}

/// Load a team by name. A root team's id derives from its name; a subteam's id comes from the
/// server (`team/get lookup_only`) and the verified team must carry that name (computed from
/// its parent's, Go's `calculateName`).
pub async fn load_by_name(
    api: &Api,
    merkle: &Merkle,
    name: &str,
    me: Option<(&User, &PukRing)>,
    users: &impl UserSource,
) -> Result<Team> {
    let parts = parse_team_name(name)?;
    let name = parts.join(".");
    let id = if parts.len() == 1 {
        root_team_id(&name, false)
    } else {
        subteam_id_of(api, &name).await?
    };
    let team = load(api, merkle, &id, me, users).await?;
    if team.name != name {
        return Err(team_err(format!(
            "team {id} is named {:?}, not {name:?}",
            team.name
        )));
    }
    Ok(team)
}

/// The server's (unverified) id for a subteam name.
pub async fn subteam_id_of(api: &Api, name: &str) -> Result<String> {
    let r = api
        .get_json(
            "team/get",
            &[("name", name), ("lookup_only", "1"), ("public", "0")],
            Auth::Required,
            &[SC_OK],
        )
        .await?;
    let id = jstr(&r, "id")?.to_lowercase();
    if id.len() != 32 || hex::decode(&id).is_err() || !id.ends_with("25") {
        return Err(team_err(format!("bad subteam id for {name:?}")));
    }
    Ok(id)
}

/// Look up and load a private implicit team by display name (`alice,bob`) and check that the
/// verified chain's members produce exactly that name (teams.md §4.2). A name with a conflict
/// suffix (`alice,bob (conflicted copy 2017-03-04 #1)`) selects that conflicted copy among the
/// ones the server lists for the name (`attemptLoadImpteamAndConflict`).
pub async fn load_implicit(
    api: &Api,
    merkle: &Merkle,
    display_name: &str,
    me: Option<(&User, &PukRing)>,
    users: &impl UserSource,
) -> Result<Team> {
    let (base, conflict) = split_conflict(display_name)?;
    let want = normalize_display_name(&base)?;
    let r = api
        .get_json(
            "team/implicit",
            &[("display_name", want.as_str()), ("public", "0")],
            Auth::Optional,
            &[SC_OK],
        )
        .await?;
    let id = match &conflict {
        None => jstr(&r, "team_id")?.to_string(),
        Some(c) => r["conflicts"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| {
                x["conflict_date"].as_str() == Some(c.date.as_str())
                    && ju64(&x["generation"]) == Some(c.generation)
            })
            .and_then(|x| x["team_id"].as_str())
            .ok_or_else(|| team_err(format!("no conflicted copy {display_name:?}")))?
            .to_lowercase(),
    };
    let team = load(api, merkle, &id, me, users).await?;
    if !team.implicit || team.public {
        return Err(team_err(format!("{id} is not a private implicit team")));
    }
    let got = team.implicit_display_name()?;
    if got != want {
        return Err(team_err(format!(
            "implicit team {id} has members {got:?}, not {want:?}"
        )));
    }
    // The conflict suffix is part of the name (Go compares the full display name, conflict
    // info included): a plain name must not resolve to a conflicted copy, nor a suffixed one to
    // another copy.
    let have = conflict_info(api, &team).await?;
    if have != conflict {
        let show = |c: &Option<ConflictInfo>| c.as_ref().map_or("no conflict".into(), ConflictInfo::suffix);
        return Err(team_err(format!(
            "implicit team {id} is {}, not {}",
            show(&have),
            show(&conflict)
        )));
    }
    Ok(team)
}

/// A conflicted implicit team (`ImplicitTeamConflictInfo`): two implicit teams came to have
/// the same members (e.g. a social assertion resolved to a user already in the other); the
/// later is shown as a "conflicted copy". Server data: the members are verified, the suffix
/// only tells the copies apart.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConflictInfo {
    pub generation: u64,
    /// `YYYY-MM-DD` (UTC).
    pub date: String,
}

impl ConflictInfo {
    /// `(conflicted copy 2017-03-04 #1)` (`FormatImplicitTeamDisplayNameSuffix`).
    pub fn suffix(&self) -> String {
        format!("(conflicted copy {} #{})", self.date, self.generation)
    }
}

/// Split a display name into its members part and conflict suffix
/// (`ParseImplicitTeamDisplayName`: `^\(conflicted copy (\d{4}-\d{2}-\d{2})( #(\d+))?\)$`,
/// generation 1 by default).
pub fn split_conflict(name: &str) -> Result<(String, Option<ConflictInfo>)> {
    let name = name.trim().to_lowercase();
    let Some((base, suffix)) = name.split_once(' ') else {
        return Ok((name, None));
    };
    let bad = || team_err(format!("bad conflict suffix {suffix:?}"));
    let inner = suffix
        .strip_prefix("(conflicted copy ")
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(bad)?;
    let (date, generation) = match inner.split_once(" #") {
        Some((d, g)) if !g.is_empty() && g.bytes().all(|c| c.is_ascii_digit()) => {
            (d, g.parse::<u64>().map_err(|_| bad())?)
        }
        Some(_) => return Err(bad()),
        None => (inner, 1),
    };
    let b = date.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' || !digits(0..4) || !digits(5..7) || !digits(8..10)
        || generation == 0
    {
        return Err(bad());
    }
    Ok((
        base.to_string(),
        Some(ConflictInfo {
            generation,
            date: date.to_string(),
        }),
    ))
}

/// `YYYY-MM-DD` of a Unix time in ms (UTC).
fn utc_date(ms: i64) -> String {
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = ms.div_euclid(86_400_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Whether an implicit team is a conflicted copy (`GetConflictInfo`: `team/conflict_info`
/// with its display name). Server data, for display only.
pub async fn conflict_info(api: &Api, t: &Team) -> Result<Option<ConflictInfo>> {
    let name = t.implicit_display_name()?;
    let r = api
        .get_json(
            "team/conflict_info",
            &[
                ("tid", t.id.as_str()),
                ("display_name", name.as_str()),
                ("public", if t.public { "1" } else { "0" }),
            ],
            if t.public {
                Auth::Optional
            } else {
                Auth::Required
            },
            &[SC_OK],
        )
        .await?;
    Ok(parse_conflict_info(&r["conflict_info"]))
}

/// `{generation, time}` (`time` in ms); generation 0 means no conflict (`IsConflict`).
fn parse_conflict_info(c: &Json) -> Option<ConflictInfo> {
    let generation = ju64(&c["generation"]).filter(|&g| g > 0)?;
    let time = c["time"].as_i64()?;
    Some(ConflictInfo {
        generation,
        date: utc_date(time),
    })
}

/// Uids whose verified sigchains the verification needs: signers of visible and hidden links, and
/// for implicit teams every member and keybase-invitee (their usernames make up the team name).
fn needed_uids(raw: &Json) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let chain = raw["chain"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let implicit = chain
        .first()
        .and_then(|l| serde_json::from_str::<Json>(l["payload_json"].as_str()?).ok())
        .is_some_and(|p| p["body"]["team"]["is_implicit"] == Json::Bool(true));
    for l in chain {
        if let Some(uid) = l["uid"]
            .as_str()
            .filter(|_| l["payload_json"].as_str().is_some_and(|p| !p.is_empty()))
        {
            out.insert(uid.to_string());
        }
        if !implicit {
            continue;
        }
        let Some(p) = l["payload_json"]
            .as_str()
            .and_then(|p| serde_json::from_str::<Json>(p).ok())
        else {
            continue;
        };
        let t = &p["body"]["team"];
        for (k, _) in ROLE_KEYS {
            for uv in t["members"][k]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Json::as_str)
            {
                out.insert(uv_uid(uv).to_string());
            }
            for inv in t["invites"][k].as_array().into_iter().flatten() {
                if inv["type"] == "keybase"
                    && let Some(n) = inv["name"].as_str()
                {
                    out.insert(uv_uid(n).to_string());
                }
            }
        }
    }
    for h in raw["hidden"].as_array().into_iter().flatten() {
        if let Some(i) = h["i"].as_str() {
            let inner = msgpack::decode(&b64_decode(i)?)?;
            let u = msgpack::get(&inner, "s").and_then(|s| msgpack::get(s, "u"));
            if let Some(u) = u.map(msgpack::as_array::<16>).transpose()? {
                out.insert(hex::encode(u));
            }
        }
    }
    out.retain(|u| hex::decode(u).map(|b| b.len()) == Ok(16));
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Visible chain

/// Parsed v2 outer link `[version, seqno, prev, curr, type, seqtype, ignore, hs_seqno, hs_hash]`.
struct Outer {
    seqno: u64,
    prev: Option<LinkId>,
    curr: LinkId,
    typ: i64,
    seqtype: i64,
    ignore: bool,
}

/// Decode a canonical msgpack array (go-codec re-encodes identically; anything else is fishy).
fn decode_outer_array(raw: &[u8]) -> Result<Vec<Value>> {
    if !matches!(raw.first(), Some(0x90..=0x9f | 0xdc | 0xdd)) {
        return Err(team_err("outer link is not a msgpack array"));
    }
    let v = msgpack::decode(raw)?;
    if msgpack::encode(&v) != raw {
        return Err(team_err("outer link is not canonical msgpack"));
    }
    match v {
        Value::Array(a) => Ok(a),
        _ => unreachable!(),
    }
}

fn opt_hash(v: Option<&Value>) -> Result<Option<LinkId>> {
    v.filter(|v| !v.is_nil())
        .map(msgpack::as_array::<32>)
        .transpose()
}

fn parse_outer_v2(raw: &[u8]) -> Result<Outer> {
    let a = decode_outer_array(raw)?;
    if !(5..=9).contains(&a.len()) || a[0].as_i64() != Some(2) {
        return Err(team_err("bad v2 outer link"));
    }
    if a.get(7).is_some_and(|v| !v.is_nil()) || a.get(8).is_some_and(|v| !v.is_nil()) {
        return Err(team_err("team link with high skip"));
    }
    Ok(Outer {
        seqno: a[1].as_u64().ok_or_else(|| team_err("bad outer seqno"))?,
        prev: opt_hash(Some(&a[2]))?,
        curr: msgpack::as_array(&a[3])?,
        typ: msgpack::as_i64(&a[4])?,
        seqtype: a.get(5).map(msgpack::as_i64).transpose()?.unwrap_or(0),
        ignore: a.get(6).and_then(Value::as_bool).unwrap_or(false),
    })
}

/// (outer type, minimum signer role) of the v2 team link types we know.
fn link_type(name: &str) -> Option<(i64, Role)> {
    Some(match name {
        "team.root" => (33, Role::Owner),
        "team.new_subteam" => (34, Role::Admin),
        "team.change_membership" => (35, Role::Admin),
        "team.rotate_key" => (36, Role::Writer),
        "team.leave" => (37, Role::RestrictedBot),
        "team.subteam_head" => (38, Role::Owner),
        "team.rename_subteam" => (39, Role::Admin),
        "team.invite" => (40, Role::Admin),
        "team.rename_up_pointer" => (41, Role::Admin),
        "team.delete_root" => (42, Role::Owner),
        "team.delete_subteam" => (43, Role::Admin),
        "team.delete_up_pointer" => (44, Role::Admin),
        "team.settings" => (46, Role::Admin),
        "team.kbfs" => (47, Role::Writer),
        "team.bot_settings" => (48, Role::Admin),
        _ => return None,
    })
}

const KNOWN_TYPES: std::ops::RangeInclusive<i64> = 33..=48;

/// Outer types the server may deliver stubbed (`checkStubbed`): subteam bookkeeping, invites,
/// settings, kbfs, bot settings, and unknown types.
fn stub_ok(typ: i64) -> bool {
    matches!(typ, 34 | 39 | 40 | 43 | 46 | 47 | 48) || !KNOWN_TYPES.contains(&typ) || typ == 45
}

/// Verify a `team/get` reply of a root team. `users` must hold the verified sigchains of every
/// uid from [`needed_uids`]. Keys are not opened here (see [`Team::open_keys`]).
pub fn verify_team(
    raw: &Json,
    id: &str,
    public: bool,
    users: &HashMap<String, User>,
) -> Result<Team> {
    verify_team_in(raw, id, public, users, &[])
}

/// [`verify_team`] for any team: `ancestors` are a subteam's verified ancestors, parent first
/// (empty for a root team). A `subteam_reader` reply (the chain as a descendant's member sees
/// it: no keys, no hidden chain) is accepted here; [`load`] only takes one for an ancestor.
pub fn verify_team_in(
    raw: &Json,
    id: &str,
    public: bool,
    users: &HashMap<String, User>,
    ancestors: &[Arc<Team>],
) -> Result<Team> {
    if raw["id"].as_str() != Some(id) {
        return Err(team_err(format!("asked for team {id}, got {}", raw["id"])));
    }
    let subteam = match id.get(30..) {
        Some("24" | "2e") if id.len() == 32 && hex::decode(id).is_ok() => false,
        Some("25") if id.len() == 32 && hex::decode(id).is_ok() => true,
        Some("2f") => return Err(team_err("public subteams are not supported")),
        _ => return Err(team_err(format!("bad team id {id:?}"))),
    };
    if subteam == ancestors.is_empty() {
        return Err(team_err(format!(
            "{id}: a subteam needs its ancestors, a root team has none"
        )));
    }
    let mut t = Team {
        id: id.into(),
        public,
        subteam_reader: raw["subteam_reader"].as_bool().unwrap_or(false),
        ancestors: ancestors.to_vec(),
        ..Default::default()
    };
    t.unblind = parse_blinding_keys(&raw["ratchet_blinding_keys"])
        .map_err(context(format!("{id} ratchet blinding keys")))?;
    let chain = raw["chain"]
        .as_array()
        .ok_or_else(|| team_err("no chain"))?;
    for l in chain {
        apply_link(&mut t, l, users).map_err(context(format!("{id} seqno {}", l["seqno"])))?;
    }
    if t.links.is_empty() {
        return Err(team_err(format!("{id}: empty chain")));
    }
    let hidden = raw["hidden"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if t.subteam_reader && !hidden.is_empty() {
        return Err(team_err(format!("{id}: hidden links for a subteam reader")));
    }
    for (i, h) in hidden.iter().enumerate() {
        apply_hidden(&mut t, h, users).map_err(context(format!("{id} hidden seqno {}", i + 1)))?;
    }
    // A subteam reader is not served the hidden chain (nor its blinding keys); it only uses
    // the membership, never the keys.
    if !t.subteam_reader {
        check_ratchets(&t)?;
        // Generations must be exactly 1..=N across both chains.
        if t.ptks.keys().copied().ne(1..=t.latest_generation()) {
            return Err(team_err(format!(
                "{id}: per-team-key generations are not contiguous"
            )));
        }
    }
    if let Some(parent) = ancestors.first() {
        check_parent_ops(&t, parent)?;
        t.name = subteam_name(&t, parent)?;
    }
    t.usernames = users
        .values()
        .map(|u| (u.uid.clone(), u.username.clone()))
        .collect();
    Ok(t)
}

/// `checkParentChildOperations`: every child half (`subteam_head`, `rename_up_pointer`) must
/// be recorded in the parent's chain at the seqno it names, with the same last name part.
fn check_parent_ops(t: &Team, parent: &Team) -> Result<()> {
    if t.parent_id.as_deref() != Some(parent.id.as_str()) {
        return Err(team_err(format!(
            "{}: parent is {:?}, not {}",
            t.id, t.parent_id, parent.id
        )));
    }
    let points = parent
        .subteam_log
        .get(&t.id)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for (seqno, name) in &t.parent_ops {
        let last = name.rsplit('.').next().unwrap_or(name);
        let found = points.iter().any(|(s, n)| {
            s == seqno
                && n.as_deref()
                    .is_some_and(|n| n.rsplit('.').next() == Some(last))
        });
        if !found {
            return Err(team_err(format!(
                "{}: parent {} does not record {name:?} at seqno {seqno}",
                t.id, parent.id
            )));
        }
    }
    Ok(())
}

/// `calculateName`: the parent's (verified) name plus our latest last part, with the root
/// ancestor and depth our own chain committed to.
fn subteam_name(t: &Team, parent: &Team) -> Result<String> {
    let last = t.name_log.last().map(|(_, p)| p.as_str()).unwrap_or("");
    let name = format!("{}.{last}", parent.name);
    let parts = parse_team_name(&name)?;
    if parts[0] != t.root_ancestor || parts.len() != t.name_depth {
        return Err(team_err(format!(
            "{}: subteam name {name:?} changed root or depth",
            t.id
        )));
    }
    Ok(name)
}

/// The parts of a team name (`TeamNameFromString`), lowercased: 2-16 characters each, letters,
/// digits and underscores (implicit team names are longer, and root only).
/// Whether `s` is a team id (32 lowercase hex digits; team names are at most 16 characters
/// per part, so a plain name never looks like one).
pub fn is_team_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn parse_team_name(name: &str) -> Result<Vec<String>> {
    let name = name.to_lowercase();
    let parts: Vec<String> = name.split('.').map(String::from).collect();
    for (i, p) in parts.iter().enumerate() {
        let implicit = i == 0 && parts.len() == 1 && p.starts_with(IMPLICIT_PREFIX);
        let ok = (implicit || (2..=16).contains(&p.len()))
            && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && !p.starts_with('_')
            || implicit;
        if !ok {
            return Err(team_err(format!("bad team name {name:?}")));
        }
    }
    Ok(parts)
}

/// Resolve a link signer to the user version (`uid%eldest_seqno`) of the incarnation whose
/// sibkey `kid` is: the current one, else one from before an account reset (links signed before
/// the signer reset stay valid, as with Go's past incarnations). The key must not have been
/// revoked before `ctime` (server-asserted time; Merkle ordering proofs are deferred, teams.md
/// §5.3), and a past incarnation's key must predate the incarnation's end (the reset).
fn signer_uv(users: &HashMap<String, User>, uid: &str, kid: &Kid, ctime: i64) -> Result<String> {
    let u = users
        .get(uid)
        .ok_or_else(|| team_err(format!("signer {uid} not loaded")))?;
    // Incarnations newest first, each past one with when it ended: the account reset (Merkle
    // reset chain), else its successor's eldest key; unknown ends refuse its keys.
    let started = |i: &User| {
        i.eldest
            .as_ref()
            .and_then(|e| i.keys.get(e))
            .map(|k| k.delegated_ctime)
    };
    let mut incarnations = vec![(u, None)];
    let mut next = u;
    for p in u.past.iter().rev() {
        incarnations.push((p, Some(p.reset_ctime.or_else(|| started(next)))));
        next = p;
    }
    let (inc, k, ended) = incarnations
        .into_iter()
        .find_map(|(i, end)| i.keys.get(kid).filter(|k| k.sibkey).map(|k| (i, k, end)))
        .ok_or_else(|| team_err(format!("{kid} is not a sibkey of {}", u.username)))?;
    if k.status == KeyStatus::Revoked && k.revoked_at.is_none_or(|(_, rc)| rc <= ctime) {
        return Err(team_err(format!(
            "signing key {kid} of {} was revoked",
            u.username
        )));
    }
    if let Some(end) = ended
        && end.is_none_or(|end| end <= ctime)
    {
        return Err(team_err(format!(
            "signing key {kid} of {} is from before their account reset",
            u.username
        )));
    }
    Ok(format!("{uid}%{}", inc.subchain_start))
}

fn apply_link(t: &mut Team, l: &Json, users: &HashMap<String, User>) -> Result<()> {
    let seqno = t.links.len() as u64 + 1;
    // Absent, null or empty is no value; anything but a string fails Go's typed decoding.
    let text = |key: &str| match &l[key] {
        Json::Null => Ok(None),
        Json::String(v) => Ok(Some(v.as_str()).filter(|v| !v.is_empty())),
        _ => Err(team_err(format!("bad {key}"))),
    };
    let (payload, sig) = (text("payload_json")?, text("sig")?);
    let (outer_raw, si) = match (payload, sig) {
        (Some(_), Some(s)) => {
            let si = NaclSigInfo::from_armored(s)?;
            si.verify()?;
            (si.payload.clone(), Some(si))
        }
        (None, None) => (b64_decode(jstr(l, "s2")?)?, None),
        // Older replies stub a link by leaving out only its payload: as Go
        // (`unpackChainLink`), read the outer link from the signature. Like an `s2` stub, it
        // is bound by the next link's prev.
        (None, Some(s)) => (NaclSigInfo::from_armored(s)?.payload, None),
        _ => return Err(team_err("link with only one of sig and payload")),
    };
    let o = parse_outer_v2(&outer_raw)?;
    if o.seqno != seqno || ju64(&l["seqno"]) != Some(seqno) || ju64(&l["version"]) != Some(2) {
        return Err(team_err("seqno/version mismatch"));
    }
    if o.prev.as_ref() != t.links.last() {
        return Err(team_err("prev does not match the previous link"));
    }
    let expected_seqtype = if t.public {
        SEQTYPE_PUBLIC
    } else {
        SEQTYPE_SEMIPRIVATE
    };
    // Some early links leave the outer seq_type unset (0). Go accepts that and then does not
    // compare it with the inner one (`AssertInnerOuterMatch`); a set one must be the chain's.
    // The inner one is always the chain's: Go compares it with where signers got their roles.
    if o.seqtype != 0 && o.seqtype != expected_seqtype {
        return Err(team_err(format!("outer seqtype {}", o.seqtype)));
    }
    let link_id = sha256(&outer_raw);
    if o.typ == 34 {
        t.has_subteams = true;
    }
    let (Some(payload), Some(si)) = (payload, si) else {
        if seqno == 1 || !stub_ok(o.typ) {
            return Err(team_err(format!(
                "link of type {} must not be stubbed",
                o.typ
            )));
        }
        t.links.push(link_id);
        return Ok(());
    };

    // Inner/outer match (AssertInnerOuterMatch).
    let j: Json = serde_json::from_str(payload)?;
    let body = &j["body"];
    if sha256(payload.as_bytes()) != o.curr {
        return Err(team_err("outer curr is not the payload hash"));
    }
    let inner_prev = j["prev"]
        .as_str()
        .map(hex::decode)
        .transpose()
        .map_err(decode_err)?;
    if j["tag"] != "signature"
        || ju64(&j["seqno"]) != Some(seqno)
        || inner_prev.as_deref() != o.prev.as_ref().map(|p| &p[..])
        || body["version"].as_i64() != Some(2)
        || j["seq_type"].as_i64() != Some(expected_seqtype)
        || j["ignore_if_unsupported"].as_bool().unwrap_or(false) != o.ignore
    {
        return Err(team_err("inner and outer link disagree"));
    }
    let typ = body["type"].as_str().unwrap_or("");
    let known = link_type(typ);
    match known {
        Some((n, _)) if n != o.typ => {
            return Err(team_err(format!("outer type {} is not {typ}", o.typ)));
        }
        None if !o.ignore || KNOWN_TYPES.contains(&o.typ) => {
            return Err(team_err(format!("unsupported link type {typ:?}")));
        }
        _ => {}
    }

    // Signature and signer.
    let kid = Kid::from_hex(body["key"]["kid"].as_str().unwrap_or(""))?;
    let uid = body["key"]["uid"].as_str().unwrap_or("");
    if si.kid != kid || l["uid"].as_str() != Some(uid) {
        return Err(team_err("signer does not match body.key"));
    }
    let ctime = j["ctime"].as_i64().ok_or_else(|| team_err("no ctime"))?;
    let signer = signer_uv(users, uid, &kid, ctime)?;

    let team = &body["team"];
    if team["id"].as_str() != Some(t.id.as_str()) {
        return Err(team_err("link is for another team"));
    }
    if !t.subteam_reader {
        add_ratchets(t, &team["ratchets"])?;
    }
    if let Some(m) = parse_merkle_ref(&body["merkle_root"])? {
        t.merkle_roots.insert(seqno, m);
    }
    let is_public = team["is_public"].as_bool().unwrap_or(false);
    let is_implicit = team["is_implicit"].as_bool().unwrap_or(false);
    if is_public != t.public || (seqno > 1 && is_implicit != t.implicit) {
        return Err(team_err("is_public/is_implicit changed"));
    }
    let admin_at = parse_admin(t, &team["admin"], expected_seqtype)?;
    let Some((_, min_role)) = known else {
        // Unknown but ignorable: chained, not applied; still only from a current member.
        if seqno == 1 || t.role(&signer) == Role::None {
            return Err(team_err(format!(
                "unknown link type {typ:?} from a non-member"
            )));
        }
        t.links.push(link_id);
        t.signed_len = t.links.len();
        return Ok(());
    };

    let present = |k: &str| !team[k].is_null();
    let mut implicit_admin = false;
    if seqno == 1 {
        match typ {
            "team.root" if !t.is_subteam_id() && admin_at.is_none() => {
                apply_root_head(t, team, &signer, is_implicit)?
            }
            // Go checks no role here: the parent's `new_subteam`, signed by a parent admin,
            // must match (checked once the parent is loaded).
            "team.subteam_head" if t.is_subteam_id() => apply_subteam_head(t, team, is_implicit)?,
            _ => return Err(team_err(format!("first link is a {typ}"))),
        }
    } else {
        let have = t.role(&signer);
        match admin_at {
            // An explicit admin location in this team must name a point where the signer was
            // an admin. Go checks only that (plus deferred ordering proofs); we also require
            // the role to still hold just before this link.
            Some(AdminAt::Own(s)) => {
                if s >= seqno || t.role_at(&signer, s) < Role::Admin || have < min_role {
                    return Err(team_err(format!("{typ} by {signer} with role {have:?}")));
                }
            }
            // An implicit admin: an admin of an ancestor at that point (`walkUpToAdmin`,
            // `assertBecameAdminAt`). If they were demoted there later, this link must
            // predate the demotion (Go's happens-before proof, checked by the loader).
            Some(AdminAt::Ancestor(i, s)) => {
                let anc = t.ancestors[i].clone();
                if let Some(demoted) = anc.became_admin_at(&signer, s)? {
                    let root = anc.merkle_roots.get(&demoted).copied().ok_or_else(|| {
                        team_err(format!(
                            "no Merkle root for the demotion at {} seqno {demoted}",
                            anc.id
                        ))
                    })?;
                    t.proofs.push(HappensBefore {
                        team: t.id.clone(),
                        seqno,
                        link: link_id,
                        root,
                    });
                }
                implicit_admin = true;
            }
            None if have < min_role => {
                return Err(team_err(format!("{typ} by {signer} with role {have:?}")));
            }
            None => {}
        }
        // Leaving and KBFS settings need an explicit role (`checkExplicitWriter`; implicit
        // admins cannot leave a subteam).
        let explicit = match typ {
            "team.leave" => Role::RestrictedBot,
            "team.kbfs" => Role::Writer,
            _ => Role::None,
        };
        if have < explicit {
            return Err(team_err(format!("{typ} by {signer} with role {have:?}")));
        }
    }
    let (needs, allowed): (&[&str], &[&str]) = match typ {
        "team.root" => (
            &["name", "members", "per_team_key"],
            &["invites", "settings", "box_summary_hash"],
        ),
        "team.subteam_head" => (
            &["name", "members", "parent", "per_team_key"],
            &["settings", "box_summary_hash"],
        ),
        "team.change_membership" => (
            &["members"],
            &[
                "per_team_key",
                "completed_invites",
                "used_invites",
                "box_summary_hash",
            ],
        ),
        "team.rotate_key" => (&["per_team_key"], &["box_summary_hash"]),
        "team.leave" => (&[], &[]),
        "team.settings" => (&["settings"], &["per_team_key", "box_summary_hash"]),
        "team.invite" => (&["invites"], &[]),
        "team.kbfs" => (&["kbfs"], &[]),
        "team.bot_settings" => (&["bot_settings"], &[]),
        "team.new_subteam" | "team.rename_subteam" | "team.delete_subteam" => (&["subteam"], &[]),
        "team.rename_up_pointer" => (&["name", "parent"], &[]),
        "team.delete_root" | "team.delete_up_pointer" => return Err(team_err("team was deleted")),
        _ => return Err(team_err(format!("{typ} is not supported"))),
    };
    for k in team.as_object().into_iter().flat_map(|m| m.keys()) {
        let k = k.as_str();
        // `entropy` only randomizes subteam links (Go ignores it).
        if !matches!(
            k,
            "id" | "is_public" | "is_implicit" | "ratchets" | "admin" | "entropy"
        ) && !needs.contains(&k)
            && !allowed.contains(&k)
        {
            return Err(team_err(format!("{typ} must not carry {k:?}")));
        }
    }
    if let Some(k) = needs.iter().find(|k| !present(k)) {
        return Err(team_err(format!("{typ} without {k:?}")));
    }

    if typ == "team.leave" {
        set_role(t, &signer, Role::None, seqno);
    }
    if t.implicit && typ == "team.change_membership" {
        check_implicit_change(t, &team["members"], &team["completed_invites"])?;
    }
    if present("members") {
        let head = seqno == 1;
        apply_members(t, &team["members"], &signer, seqno, head, implicit_admin)?;
    }
    match typ {
        "team.new_subteam" | "team.rename_subteam" | "team.delete_subteam" => {
            apply_subteam_op(t, typ, &team["subteam"], seqno)?
        }
        "team.rename_up_pointer" => apply_rename_up(t, team, seqno)?,
        _ => {}
    }
    if present("invites") {
        apply_invites(t, &team["invites"])?;
    }
    if present("bot_settings") {
        apply_bot_settings(t, &team["bot_settings"])?;
    }
    if let Some(open) = team["settings"]["open"].as_object() {
        // `parseTeamSettings`: only the open flag matters here (box audits skip open teams).
        if t.implicit {
            return Err(team_err("an implicit team cannot be open"));
        }
        t.open = open.get("enabled").and_then(Json::as_bool).unwrap_or(false);
    }
    if present("kbfs") {
        apply_kbfs(t, &team["kbfs"])?;
    }
    if let Some(done) = team["completed_invites"].as_object() {
        for id in done.keys() {
            t.invites.remove(id);
        }
    }
    if present("per_team_key") {
        let p = &team["per_team_key"];
        let g = ju64(&p["generation"])
            .filter(|&g| g > 0)
            .ok_or_else(|| team_err("bad PTK generation"))? as u32;
        let sig_kid = Kid::from_hex(jstr(p, "signing_kid")?)?;
        let enc_kid = Kid::from_hex(jstr(p, "encryption_kid")?)?;
        if sig_kid.nacl_public(KID_TYPE_ED25519).is_none()
            || enc_kid.nacl_public(KID_TYPE_DH).is_none()
        {
            return Err(team_err("bad PTK KIDs"));
        }
        verify_reverse_sig(
            &j,
            &["team", "per_team_key"],
            jstr(p, "reverse_sig")?,
            &sig_kid,
        )
        .map_err(team_err)?;
        add_ptk(
            t,
            PtkPublic {
                generation: g,
                sig_kid,
                enc_kid,
                seqno,
                hidden: false,
                seed_check: None,
            },
        )?;
    }
    t.links.push(link_id);
    t.signed_len = t.links.len();
    Ok(())
}

/// Decode `ratchet_blinding_keys` (base64 msgpack `[{b: Tail{h, s, t}, r: {k, r}, v: 1}]`) and
/// check each blinding: `HMAC-SHA512(k, msgpack(b))[..32] == r` (`teams/hidden/ratchet.go:135-234`).
pub(crate) fn parse_blinding_keys(v: &Json) -> Result<HashMap<[u8; 32], (u64, LinkId)>> {
    let mut out = HashMap::new();
    let s = match v {
        Json::Null => return Ok(out),
        Json::String(s) if s.is_empty() => return Ok(out),
        Json::String(s) => s,
        _ => return Err(team_err("ratchet blinding keys are not a string")),
    };
    let list = msgpack::decode(&b64_decode(s)?)?;
    for o in list
        .as_array()
        .ok_or_else(|| team_err("ratchet blinding keys are not a list"))?
    {
        if mget(o, "v")?.as_u64() != Some(1) {
            return Err(team_err("unknown ratchet version"));
        }
        let b = mget(o, "b")?;
        let tail = (
            msgpack::as_array::<32>(mget(b, "h")?)?,
            mget(b, "s")?
                .as_u64()
                .ok_or_else(|| team_err("bad ratchet seqno"))?,
            msgpack::as_i64(mget(b, "t")?)?,
        );
        let r = mget(o, "r")?;
        let key: [u8; 32] = msgpack::as_array(mget(r, "k")?)?;
        let ratchet: [u8; 32] = msgpack::as_array(mget(r, "r")?)?;
        if ratchet_of(&key, tail) != ratchet {
            return Err(team_err("ratchet blinding check failed"));
        }
        if tail.2 != SEQTYPE_TEAM_HIDDEN {
            return Err(team_err("ratchet for another chain type"));
        }
        out.insert(ratchet, (tail.1, tail.0));
    }
    Ok(out)
}

/// `HMAC-SHA512(key, msgpack({h, s, t}))[..32]` (`RatchetBlind.compute`).
pub(crate) fn ratchet_of(key: &[u8; 32], (h, s, t): ([u8; 32], u64, i64)) -> [u8; 32] {
    let tail = msgpack::map([
        ("h", msgpack::bin(h.to_vec())),
        ("s", Value::from(s)),
        ("t", Value::from(t)),
    ]);
    *team_derive(key, &msgpack::encode(&tail))
}

/// Record the ratchets of a visible link (`consumeRatchets`): each must be unblinded, and two
/// ratchets must not disagree about a hidden link.
fn add_ratchets(t: &mut Team, ratchets: &Json) -> Result<()> {
    for r in ratchets.as_array().into_iter().flatten() {
        let r: [u8; 32] = hex::decode(r.as_str().unwrap_or(""))
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| team_err("bad ratchet"))?;
        let &(seqno, id) = t.unblind.get(&r).ok_or_else(|| {
            team_err(format!("missing unblinding for ratchet {}", hex::encode(r)))
        })?;
        if seqno == 0 {
            return Err(team_err("ratchet to hidden seqno 0"));
        }
        t.ratchet_links
            .entry(seqno)
            .or_insert(t.links.len() as u64 + 1);
        if *t.ratchets.entry(seqno).or_insert(id) != id {
            return Err(team_err(format!(
                "ratchets disagree about hidden link {seqno}"
            )));
        }
    }
    Ok(())
}

/// The hidden chain must reach every ratchet and contain the ratcheted links
/// (`checkExpectedHighSeqno`, `checkRatchet`).
fn check_ratchets(t: &Team) -> Result<()> {
    for (&seqno, id) in &t.ratchets {
        match t.hidden_links.get(seqno as usize - 1) {
            Some(have) if have == id => {}
            Some(_) => {
                return Err(team_err(format!(
                    "{}: hidden link {seqno} contradicts a ratchet",
                    t.id
                )));
            }
            None => {
                return Err(team_err(format!(
                    "{}: server withholds the hidden chain up to ratcheted seqno {seqno}",
                    t.id
                )));
            }
        }
    }
    Ok(())
}

/// `parseTeamBotSettings`: `[{bot: {uid, eldest_seqno}, cmds, mentions, triggers?, convs?}]`,
/// each for a current restricted bot.
/// `parseKBFSTLFUpgrade`: a TLF id associated with the team, and/or the hash of the legacy KBFS
/// keyset stored with it (one per application; a later link replaces it).
fn apply_kbfs(t: &mut Team, v: &Json) -> Result<()> {
    if let Some(id) = v["tlf"]["id"].as_str() {
        if id.len() != 32 || hex::decode(id).is_err() {
            return Err(team_err("bad KBFS TLF id"));
        }
        t.kbfs_tlf_ids.insert(id.to_lowercase());
    }
    let k = &v["legacy_tlf_upgrade"];
    if !k.is_null() {
        let app = ju64(&k["app_type"]).ok_or_else(|| team_err("bad legacy upgrade app"))?;
        let team_generation = ju64(&k["team_generation"])
            .and_then(|g| u32::try_from(g).ok())
            .ok_or_else(|| team_err("bad legacy upgrade generation"))?;
        let legacy_generation = k["legacy_generation"]
            .as_i64()
            .ok_or_else(|| team_err("bad legacy KBFS generation"))?;
        let keyset_hash = jstr(k, "encrypted_keyset_hash")?.to_lowercase();
        t.legacy_upgrades.insert(
            app,
            LegacyUpgrade {
                keyset_hash,
                team_generation,
                legacy_generation,
            },
        );
    }
    Ok(())
}

fn apply_bot_settings(t: &mut Team, v: &Json) -> Result<()> {
    let strings = |j: &Json| -> Result<Vec<String>> {
        match j {
            Json::Null => Ok(vec![]),
            Json::Array(a) => a
                .iter()
                .map(|s| {
                    s.as_str()
                        .map(String::from)
                        .ok_or_else(|| team_err("bad bot settings"))
                })
                .collect(),
            _ => Err(team_err("bad bot settings")),
        }
    };
    for b in v
        .as_array()
        .ok_or_else(|| team_err("bot settings are not a list"))?
    {
        let uid = jstr(&b["bot"], "uid")?;
        let eldest = ju64(&b["bot"]["eldest_seqno"]).ok_or_else(|| team_err("bad bot uv"))?;
        let uv = format!("{uid}%{eldest}");
        if t.role(&uv) != Role::RestrictedBot {
            return Err(team_err(format!(
                "bot settings for {uv}, not a restricted bot"
            )));
        }
        let settings = BotSettings {
            cmds: b["cmds"].as_bool().unwrap_or(false),
            mentions: b["mentions"].as_bool().unwrap_or(false),
            triggers: strings(&b["triggers"])?,
            convs: strings(&b["convs"])?,
        };
        t.bot_settings.insert(uv, settings);
    }
    Ok(())
}

/// `{seqno, ctime, hash_meta}` of a link's `body.merkle_root` (absent in very old links).
fn parse_merkle_ref(v: &Json) -> Result<Option<MerkleRef>> {
    if v.is_null() {
        return Ok(None);
    }
    let seqno = ju64(&v["seqno"]).ok_or_else(|| team_err("bad merkle_root seqno"))?;
    let hash_meta = hex::decode(jstr(v, "hash_meta")?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| team_err("bad merkle_root hash_meta"))?;
    Ok(Some(MerkleRef { seqno, hash_meta }))
}

/// `body.team.admin = {team_id, seqno, seq_type}`: this team or one of its ancestors.
fn parse_admin(t: &Team, a: &Json, seqtype: i64) -> Result<Option<AdminAt>> {
    if a.is_null() {
        return Ok(None);
    }
    let seqno = ju64(&a["seqno"])
        .filter(|&s| s > 0)
        .ok_or_else(|| team_err("bad admin seqno"))?;
    if a["seq_type"].as_i64() != Some(seqtype) {
        return Err(team_err("admin location in a chain of another type"));
    }
    let id = jstr(a, "team_id")?;
    if id == t.id {
        return Ok(Some(AdminAt::Own(seqno)));
    }
    let i = t
        .ancestors
        .iter()
        .position(|x| x.id == id)
        .ok_or_else(|| team_err(format!("admin location in {id}, not an ancestor")))?;
    Ok(Some(AdminAt::Ancestor(i, seqno)))
}

/// `team.root` (the chain's first link): the name derives the id, the signer is an owner.
fn apply_root_head(t: &mut Team, team: &Json, signer: &str, is_implicit: bool) -> Result<()> {
    let name = jstr(team, "name")?;
    if name.contains('.') || root_team_id(name, t.public) != t.id {
        return Err(team_err(format!("team id does not match name {name:?}")));
    }
    if name.starts_with(IMPLICIT_PREFIX) != is_implicit || (t.public && !is_implicit) {
        return Err(team_err("bad implicit flag"));
    }
    let owners = team["members"]["owner"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if !owners
        .iter()
        .filter_map(Json::as_str)
        .any(|o| parse_uv(o).is_ok_and(|u| u == signer))
    {
        return Err(team_err("root link not signed by an owner"));
    }
    if team["members"]["none"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
    {
        return Err(team_err("root link removes members"));
    }
    t.name = name.to_lowercase();
    t.implicit = is_implicit;
    t.root_ancestor = t.name.clone();
    t.name_depth = 1;
    t.name_log = vec![(1, t.name.clone())];
    Ok(())
}

/// `team.subteam_head`: a private, explicit subteam's first link, naming its parent and the
/// parent's seqno that made it.
fn apply_subteam_head(t: &mut Team, team: &Json, is_implicit: bool) -> Result<()> {
    let name = jstr(team, "name")?;
    let parts = parse_team_name(name)?;
    if parts.len() < 2 || is_implicit || t.public {
        return Err(team_err(format!("bad subteam head {name:?}")));
    }
    let (parent, pseq) = parse_parent(team)?;
    t.parent_id = Some(parent);
    t.root_ancestor = parts[0].clone();
    t.name_depth = parts.len();
    t.name_log = vec![(1, parts[parts.len() - 1].clone())];
    t.name = parts.join(".");
    t.parent_ops.push((pseq, t.name.clone()));
    Ok(())
}

/// `{id, seqno, seq_type}` of `body.team.parent`.
fn parse_parent(team: &Json) -> Result<(String, u64)> {
    let p = &team["parent"];
    let id = jstr(p, "id")?.to_lowercase();
    if id.len() != 32
        || hex::decode(&id).is_err()
        || p["seq_type"].as_i64() != Some(SEQTYPE_SEMIPRIVATE)
    {
        return Err(team_err("bad parent"));
    }
    let seqno = ju64(&p["seqno"])
        .filter(|&s| s > 0)
        .ok_or_else(|| team_err("bad parent seqno"))?;
    Ok((id, seqno))
}

/// `team.rename_up_pointer` (child half of a rename): same parent, root and depth.
fn apply_rename_up(t: &mut Team, team: &Json, seqno: u64) -> Result<()> {
    let (parent, pseq) = parse_parent(team)?;
    let name = jstr(team, "name")?;
    let parts = parse_team_name(name)?;
    if t.parent_id.as_deref() != Some(parent.as_str())
        || parts.len() != t.name_depth
        || parts[0] != t.root_ancestor
    {
        return Err(team_err(format!("bad subteam rename to {name:?}")));
    }
    t.name_log.push((seqno, parts[parts.len() - 1].clone()));
    t.parent_ops.push((pseq, parts.join(".")));
    Ok(())
}

/// `new_subteam`, `rename_subteam`, `delete_subteam` (parent halves): the subteam's name is
/// one level below ours, under our name's last part at this seqno (`assertSubteamName`), and
/// its log moves forward (`informSubteam`, `informSubteamDelete`).
fn apply_subteam_op(t: &mut Team, typ: &str, st: &Json, seqno: u64) -> Result<()> {
    if t.implicit {
        return Err(team_err("subteams of an implicit team"));
    }
    let id = jstr(st, "id")?.to_lowercase();
    if id.len() != 32 || hex::decode(&id).is_err() || !matches!(&id[30..], "25" | "2f") {
        return Err(team_err(format!("bad subteam id {id:?}")));
    }
    let name = jstr(st, "name")?;
    let parts = parse_team_name(name)?;
    if parts[0] != t.root_ancestor
        || parts.len() != t.name_depth + 1
        || parts[parts.len() - 2] != t.last_part_at(seqno)
    {
        return Err(team_err(format!(
            "{name:?} is not a subteam name of {}",
            t.name
        )));
    }
    let log = t.subteam_log.entry(id.clone()).or_default();
    if let Some((last, n)) = log.last() {
        if *last >= seqno {
            return Err(team_err(format!("subteam {id} log out of order")));
        }
        if n.is_none() && typ != "team.delete_subteam" {
            return Err(team_err(format!("subteam {id} was deleted")));
        }
    }
    let entry = (typ != "team.delete_subteam").then(|| parts.join("."));
    log.push((seqno, entry));
    Ok(())
}

fn set_role(t: &mut Team, uv: &str, role: Role, seqno: u64) {
    t.log.entry(uv.into()).or_default().push((seqno, role));
    // Go's `inform`: settings only apply to a restricted bot.
    if role != Role::RestrictedBot {
        t.bot_settings.remove(uv);
    }
    if role == Role::None {
        t.members.remove(uv);
    } else {
        t.members.insert(uv.into(), role);
    }
}

/// Apply a `members` section. `head` is the chain's first link (whose signer need not be a
/// member yet); an implicit admin is never an explicit owner. Subteams have no owners
/// (`sanityCheckMembers` with `disallowOwners`).
fn apply_members(
    t: &mut Team,
    m: &Json,
    signer: &str,
    seqno: u64,
    head: bool,
    implicit_admin: bool,
) -> Result<()> {
    let signer_owner =
        (head && !t.is_subteam()) || (!implicit_admin && t.role(signer) == Role::Owner);
    let mut seen = BTreeSet::new();
    for (k, role) in ROLE_KEYS {
        for uv in m[k].as_array().into_iter().flatten() {
            let uv = parse_uv(uv.as_str().ok_or_else(|| team_err("bad member entry"))?)?;
            if !seen.insert(uv.clone()) {
                return Err(team_err(format!("{uv} listed twice")));
            }
            if t.is_subteam() && (role == Role::Owner || (head && role == Role::None)) {
                return Err(team_err(format!("subteam member {uv} with role {role:?}")));
            }
            if !signer_owner && (role == Role::Owner || t.role(&uv) == Role::Owner) {
                return Err(team_err("only owners may add or change owners"));
            }
            if t.implicit
                && !matches!(
                    role,
                    Role::Owner | Role::Reader | Role::Bot | Role::RestrictedBot | Role::None
                )
            {
                return Err(team_err(format!("implicit team member with role {role:?}")));
            }
            // A keybase invite for this user becomes obsolete.
            let uid = uv_uid(&uv).to_string();
            t.invites
                .retain(|_, i| !(i.typ == "keybase" && uv_uid(&i.name) == uid));
            set_role(t, &uv, role, seqno);
        }
    }
    Ok(())
}

/// Implicit teams allow only three kinds of membership change (`chain.go`, LinkTypeChangeMembership):
/// resolving an invite (one addition per completed active invite), replacing a reset user by a
/// newer incarnation of the same uid, and adding/removing bots.
fn check_implicit_change(t: &Team, members: &Json, completed: &Json) -> Result<()> {
    let eldest = |uv: &str| {
        uv.split('%')
            .nth(1)
            .and_then(|e| e.parse::<u64>().ok())
            .unwrap_or(1)
    };
    let mut invitees = BTreeSet::new();
    let mut completed_uvs = Vec::new();
    for (id, uv) in completed.as_object().into_iter().flatten() {
        if !t.invites.contains_key(id) {
            return Err(team_err(format!("completed invite {id} was not active")));
        }
        let uv = parse_uv(uv.as_str().unwrap_or(""))?;
        invitees.insert(uv_uid(&uv).to_string());
        completed_uvs.push(uv);
    }
    let mut n_completed = completed_uvs.len() as i64;
    let list = |k: &str| -> Result<Vec<String>> {
        members[k]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| parse_uv(v.as_str().unwrap_or("")))
            .collect()
    };
    // uid -> (removed uv, satisfied)
    let mut removals: BTreeMap<String, (String, bool)> = list("none")?
        .into_iter()
        .map(|uv| (uv_uid(&uv).to_string(), (uv, false)))
        .collect();
    let mut expected = 0i64;
    let mut additions = BTreeSet::new();
    for uv in list("owner")?.into_iter().chain(list("reader")?) {
        let uid = uv_uid(&uv).to_string();
        match removals.get_mut(&uid) {
            Some((old, satisfied)) => {
                if eldest(old) >= eldest(&uv) {
                    return Err(team_err(format!(
                        "{uv} replaces a newer or equal incarnation {old}"
                    )));
                }
                *satisfied = true;
                if invitees.contains(&uid) {
                    expected += 1;
                    additions.insert(uid);
                }
            }
            None => {
                expected += 1;
                additions.insert(uid);
            }
        }
    }
    for (old, satisfied) in removals.values() {
        if !satisfied && !matches!(t.role(old), Role::Bot | Role::RestrictedBot) {
            return Err(team_err(format!(
                "implicit team removal of {old} without a successor"
            )));
        }
    }
    for uv in &completed_uvs {
        if !additions.contains(uv_uid(uv)) {
            if t.role(uv) == Role::None {
                return Err(team_err(format!("completed invite for non-member {uv}")));
            }
            n_completed -= 1;
        }
    }
    if expected != n_completed {
        return Err(team_err(format!(
            "illegal implicit team membership change ({expected} != {n_completed})"
        )));
    }
    Ok(())
}

fn apply_invites(t: &mut Team, inv: &Json) -> Result<()> {
    for (k, role) in ROLE_KEYS {
        for i in inv[k].as_array().into_iter().flatten() {
            if role == Role::None {
                return Err(team_err("invite with role none"));
            }
            t.invites.insert(
                jstr(i, "id")?.into(),
                Invite {
                    role,
                    typ: jstr(i, "type")?.into(),
                    name: jstr(i, "name")?.into(),
                },
            );
        }
    }
    for id in inv["cancel"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
    {
        t.invites.remove(id);
    }
    Ok(())
}

fn add_ptk(t: &mut Team, p: PtkPublic) -> Result<()> {
    if t.ptks.contains_key(&p.generation) {
        return Err(team_err(format!(
            "per-team-key generation {} introduced twice",
            p.generation
        )));
    }
    t.ptks.insert(p.generation, p);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Hidden chain (sig3)

fn mget<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    msgpack::get(v, k).ok_or_else(|| team_err(format!("sig3: missing field {k:?}")))
}

fn mset(v: &mut Value, k: &str, x: Value) {
    if let Value::Map(m) = v
        && let Some(e) = m.iter_mut().find(|(key, _)| key.as_str() == Some(k))
    {
        e.1 = x;
    }
}

fn verify_sig3(kid: &Kid, outer: &[u8], sig: &[u8; 64]) -> Result<()> {
    kid.verify(&[SIG3_PREFIX, outer].concat(), sig)
}


/// May `uv` sign hidden link `hidden_links.len() + 1`, whose parent is visible seqno `pseq`?
/// A writer at the parent position, or an admin at the location `admin` names (this team or
/// an ancestor; Go does not check hidden signers, see teams.md §5.7). An implicit admin since
/// demoted in the ancestor needs a happens-before proof, returned.
fn check_hidden_signer(
    t: &Team,
    uv: &str,
    pseq: u64,
    admin: Option<&(String, u64)>,
) -> Result<Option<HappensBefore>> {
    match admin {
        None if t.role_at(uv, pseq) >= Role::Writer => Ok(None),
        None => Err(team_err(format!(
            "hidden rotation by {uv}, not a writer at seqno {pseq}"
        ))),
        Some((id, s)) if *id == t.id => {
            // An old promotion is not enough: the signer must still hold a role that may
            // rotate at the parent position (not demoted to reader or removed since).
            let s = *s;
            if s == 0
                || s > pseq
                || t.role_at(uv, s) < Role::Admin
                || t.role_at(uv, pseq) < Role::Writer
            {
                return Err(team_err(format!("hidden rotation by {uv}, not an admin")));
            }
            Ok(None)
        }
        Some((id, s)) => {
            let anc = t
                .ancestors
                .iter()
                .find(|x| x.id == *id)
                .ok_or_else(|| team_err("hidden admin location not in an ancestor"))?;
            let Some(demoted) = anc.became_admin_at(uv, *s)? else {
                return Ok(None);
            };
            let root = anc.merkle_roots.get(&demoted).copied().ok_or_else(|| {
                team_err(format!("no Merkle root for the demotion at {id}"))
            })?;
            // The hidden chain has no leaf of its own: the link must be pinned by a visible
            // link's ratchet (at it or a later hidden link, which chains back to it), and that
            // visible link must predate the demotion.
            let hseq = t.hidden_links.len() as u64 + 1;
            let v = t
                .ratchet_links
                .range(hseq..)
                .map(|(_, &v)| v)
                .min()
                .ok_or_else(|| {
                    team_err(format!(
                        "hidden link {hseq} by {uv}, demoted in {id} since, is not committed \
                         by any ratchet"
                    ))
                })?;
            Ok(Some(HappensBefore {
                team: t.id.clone(),
                seqno: v,
                link: t.links[v as usize - 1],
                root,
            }))
        }
    }
}
fn apply_hidden(t: &mut Team, h: &Json, users: &HashMap<String, User>) -> Result<()> {
    let seqno = t.hidden_links.len() as u64 + 1;
    let outer_raw = b64_decode(jstr(h, "o")?)?;
    let a = decode_outer_array(&outer_raw)?;
    if a.len() != 8 || a[0].as_i64() != Some(3) || a[5].as_i64() != Some(SEQTYPE_TEAM_HIDDEN) {
        return Err(team_err("bad sig3 outer link"));
    }
    if a[1].as_u64() != Some(seqno) || opt_hash(Some(&a[2]))?.as_ref() != t.hidden_links.last() {
        return Err(team_err("hidden chain seqno/prev mismatch"));
    }
    let curr: LinkId = msgpack::as_array(&a[3])?;
    let typ = msgpack::as_i64(&a[4])?;
    let ignore = a[6].as_bool().ok_or_else(|| team_err("bad ignore flag"))?;
    if !a[7].is_nil() {
        return Err(team_err("encrypted hidden links are not supported"));
    }
    let link_id = sha256(&outer_raw);
    let (Some(i), Some(s)) = (h["i"].as_str(), h["s"].as_str()) else {
        if !h["i"].is_null() || !h["s"].is_null() {
            return Err(team_err("hidden link with only one of inner and sig"));
        }
        // Stubbed: chained only. A missing key generation fails the continuity check.
        t.hidden_links.push(link_id);
        return Ok(());
    };
    let inner_raw = b64_decode(i)?;
    if sha256(&inner_raw) != curr {
        return Err(team_err("inner hash mismatch"));
    }
    let mut inner = msgpack::decode(&inner_raw)?;
    if msgpack::encode(&inner) != inner_raw {
        return Err(team_err("inner link is not canonical msgpack"));
    }
    let sig: [u8; 64] = msgpack::as_array(&msgpack::decode(&b64_decode(s)?)?)?;
    let signer = mget(&inner, "s")?;
    let kid = Kid::from_bytes(msgpack::as_bytes(mget(signer, "k")?)?)?;
    verify_sig3(&kid, &outer_raw, &sig)?;
    if typ != LINK_TYPE_ROTATE_KEY {
        if !ignore {
            return Err(team_err(format!("unsupported hidden link type {typ}")));
        }
        t.hidden_links.push(link_id);
        return Ok(());
    }

    // Team section and signer authority at the parent (visible) chain position.
    let tm = mget(&inner, "t")?;
    if hex::encode(msgpack::as_array::<16>(mget(tm, "i")?)?) != t.id
        || mget(tm, "p")?.as_bool() != Some(t.public)
        || mget(tm, "m")?.as_bool() != Some(t.implicit)
    {
        return Err(team_err("hidden link team section mismatch"));
    }
    let admin = msgpack::get(tm, "a").filter(|a| !a.is_nil());
    let p = mget(&inner, "p")?;
    let pseq = mget(p, "s")?.as_u64().unwrap_or(0);
    let phash: LinkId = msgpack::as_array(mget(p, "h")?)?;
    let parent_type = if t.public {
        SEQTYPE_PUBLIC
    } else {
        SEQTYPE_SEMIPRIVATE
    };
    if mget(p, "t")?.as_i64() != Some(parent_type)
        || pseq == 0
        || t.links.get(pseq as usize - 1) != Some(&phash)
    {
        return Err(team_err("parent pointer does not match the visible chain"));
    }
    let uid = hex::encode(msgpack::as_array::<16>(mget(signer, "u")?)?);
    let ctime = msgpack::as_i64(mget(&inner, "c")?)?;
    let uv = signer_uv(users, &uid, &kid, ctime)?;
    if mget(signer, "e")?.as_u64() != uv.split('%').nth(1).and_then(|e| e.parse().ok()) {
        return Err(team_err("signer eldest seqno mismatch"));
    }
    let admin = admin
        .map(|a| {
            Ok::<_, Error>((
                hex::encode(msgpack::as_array::<16>(mget(a, "i")?)?),
                mget(a, "s")?.as_u64().unwrap_or(0),
            ))
        })
        .transpose()?;
    if let Some(p) = check_hidden_signer(t, &uv, pseq, admin.as_ref())? {
        t.proofs.push(p);
    }
    if let Some(m) = msgpack::get(&inner, "m")
        && let (Some(s), Some(h)) = (msgpack::get(m, "s"), msgpack::get(m, "h"))
        && let (Some(seqno), Ok(hash_meta)) = (s.as_u64(), msgpack::as_array::<32>(h))
    {
        t.hidden_merkle_roots.insert(
            t.hidden_links.len() as u64 + 1,
            MerkleRef { seqno, hash_meta },
        );
    }

    // PTKs and their reverse sigs, verified last to first as Go signs them.
    let ptks = mget(mget(&inner, "b")?, "k")?
        .as_array()
        .ok_or_else(|| team_err("bad rotate-key body"))?
        .clone();
    if ptks.is_empty() {
        return Err(team_err("rotate-key link without keys"));
    }
    let mut parsed = Vec::new();
    for p in &ptks {
        if mget(p, "t")?.as_u64() != Some(0) || ptks.len() != 1 {
            return Err(team_err(
                "only a single READER key per hidden link is supported",
            ));
        }
        let check = mget(p, "c")?;
        if mget(check, "v")?.as_u64() != Some(1) {
            return Err(team_err("unknown seed check version"));
        }
        let sig_kid = Kid::from_bytes(msgpack::as_bytes(mget(p, "s")?)?)?;
        let enc_kid = Kid::from_bytes(msgpack::as_bytes(mget(p, "e")?)?)?;
        if sig_kid.nacl_public(KID_TYPE_ED25519).is_none()
            || enc_kid.nacl_public(KID_TYPE_DH).is_none()
        {
            return Err(team_err("bad PTK KIDs"));
        }
        let g = mget(p, "g")?
            .as_u64()
            .filter(|&g| g > 0)
            .ok_or_else(|| team_err("bad generation"))? as u32;
        let rsig: [u8; 64] = msgpack::as_array(mget(p, "r")?)?;
        parsed.push((
            PtkPublic {
                generation: g,
                sig_kid,
                enc_kid,
                seqno,
                hidden: true,
                seed_check: Some(msgpack::as_array(mget(check, "h")?)?),
            },
            rsig,
        ));
    }
    for (idx, (ptk, rsig)) in parsed.iter().enumerate().rev() {
        let mut list = ptks.clone();
        for p in &mut list[idx..] {
            mset(p, "r", Value::Nil);
        }
        if let Value::Map(m) = &mut inner
            && let Some(b) = m.iter_mut().find(|(k, _)| k.as_str() == Some("b"))
        {
            mset(&mut b.1, "k", Value::Array(list));
        }
        let mut outer = a.clone();
        outer[3] = msgpack::bin(sha256(&msgpack::encode(&inner)).to_vec());
        verify_sig3(&ptk.sig_kid, &msgpack::encode(&Value::Array(outer)), rsig)
            .map_err(|_| team_err("bad PTK reverse signature"))?;
    }
    for (ptk, _) in parsed {
        add_ptk(t, ptk)?;
    }
    t.hidden_links.push(link_id);
    t.hidden_signed_len = t.hidden_links.len();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PukKeys;

    #[test]
    fn signers_of_past_incarnations() {
        let key = |b: u8, delegated: i64| {
            let kid = Kid::from_hex(&format!("0120{}0a", hex::encode([b; 32]))).unwrap();
            let info = crate::user::KeyInfo {
                kid: kid.clone(),
                sibkey: true,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: delegated,
                revoked_at: None,
            };
            (kid, info)
        };
        let uid = format!("{}19", "22".repeat(15));
        let (old_kid, old) = key(1, 100);
        let (new_kid, new) = key(2, 2000);
        let mut past = User {
            uid: uid.clone(),
            username: "signer".into(),
            subchain_start: 1,
            eldest: Some(old_kid.clone()),
            tail: Some((3, [0; 32])),
            reset_ctime: Some(1000),
            ..Default::default()
        };
        past.keys.insert(old_kid.clone(), old);
        let mut user = User {
            uid: uid.clone(),
            username: "signer".into(),
            subchain_start: 4,
            eldest: Some(new_kid.clone()),
            ..Default::default()
        };
        user.keys.insert(new_kid.clone(), new);
        user.past = vec![past];
        let users = HashMap::from([(uid.clone(), user)]);
        // Links signed before the reset resolve to the old user version.
        assert_eq!(
            signer_uv(&users, &uid, &old_kid, 500).unwrap(),
            format!("{uid}%1")
        );
        assert_eq!(
            signer_uv(&users, &uid, &new_kid, 2500).unwrap(),
            format!("{uid}%4")
        );
        // The old key signs nothing after the reset.
        assert!(signer_uv(&users, &uid, &old_kid, 1000).is_err());
        // Without a reset time, the next incarnation's eldest key bounds it.
        let mut users = users;
        let u = users.get_mut(&uid).unwrap();
        u.past[0].reset_ctime = None;
        assert!(signer_uv(&users, &uid, &old_kid, 1500).is_ok());
        assert!(signer_uv(&users, &uid, &old_kid, 2000).is_err());
        // Revocations inside the old incarnation still count.
        let u = users.get_mut(&uid).unwrap();
        let k = u.past[0].keys.get_mut(&old_kid).unwrap();
        k.status = KeyStatus::Revoked;
        k.revoked_at = Some((3, 400));
        assert!(signer_uv(&users, &uid, &old_kid, 500).is_err());
        assert!(signer_uv(&users, &uid, &old_kid, 300).is_ok());
    }
    #[test]
    fn display_names() {
        assert_eq!(normalize_display_name("Bob,alice").unwrap(), "alice,bob");
        assert_eq!(normalize_display_name("b,a#c,a").unwrap(), "a,b#c");
        assert!(normalize_display_name("#a").is_err());
        assert!(normalize_display_name("a,b (conflicted copy 2017-03-04 #1)").is_err());
    }

    #[test]
    fn conflict_suffixes() {
        let c = |date: &str, generation| ConflictInfo {
            generation,
            date: date.into(),
        };
        assert_eq!(split_conflict("Bob,alice").unwrap(), ("bob,alice".into(), None));
        assert_eq!(
            split_conflict("a,b (conflicted copy 2017-03-04 #2)").unwrap(),
            ("a,b".into(), Some(c("2017-03-04", 2)))
        );
        assert_eq!(
            split_conflict("a,b (Conflicted copy 2017-03-04)").unwrap().1,
            Some(c("2017-03-04", 1))
        );
        for bad in [
            "a,b (conflicted copy 2017-3-04 #1)",
            "a,b (conflicted copy 2017-03-04 #0)",
            "a,b (conflicted copy 2017-03-04 #)",
            "a,b (copy 2017-03-04 #1)",
            "a,b x",
        ] {
            assert!(split_conflict(bad).is_err(), "{bad}");
        }
        assert_eq!(c("2017-03-04", 1).suffix(), "(conflicted copy 2017-03-04 #1)");
        // 2019-05-07 13:59:10 UTC.
        let info = serde_json::json!({"generation": 3, "time": 1_557_237_550_000_i64});
        assert_eq!(parse_conflict_info(&info), Some(c("2019-05-07", 3)));
        assert_eq!(parse_conflict_info(&serde_json::json!({"generation": 0, "time": 1})), None);
        assert_eq!(parse_conflict_info(&Json::Null), None);
    }

    #[test]
    fn root_ids() {
        // Live: team rkbt249306 (created by the test account B).
        assert_eq!(
            root_team_id("rkbt249306", false),
            "f4f862a71aab7cf1e9cb3bc2f450bd24"
        );
    }

    /// Two hidden RotateKey links (generations 2, 3) generated with Go's `sig3` package
    /// (team id 11..1124, signer seed 03.., seeds 10.., 20.., 30.., parent pointer {ab.., 2, 3}).
    fn hidden_fixture() -> (Team, Json, HashMap<String, User>) {
        let hidden: Json =
            serde_json::from_str(include_str!("../tests/data/team/hidden_go.json")).unwrap();
        let signer = SigningKey::from_seed(&[3; 32]).kid();
        let uid = format!("{}19", "22".repeat(15));
        let mut user = User {
            uid: uid.clone(),
            username: "signer".into(),
            subchain_start: 1,
            ..Default::default()
        };
        user.keys.insert(
            signer.clone(),
            crate::user::KeyInfo {
                kid: signer,
                sibkey: true,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: 0,
                revoked_at: None,
            },
        );
        let seed1 = [0x10; 32];
        let mut t = Team {
            id: format!("{}24", "11".repeat(15)),
            implicit: false,
            links: vec![[1; 32], [0xab; 32]],
            ..Default::default()
        };
        t.ptks.insert(
            1,
            PtkPublic {
                generation: 1,
                sig_kid: SigningKey::from_seed(&team_derive(&seed1, CTX_EDDSA)).kid(),
                enc_kid: DhKey::from_secret(&team_derive(&seed1, CTX_DH)).kid(),
                seqno: 1,
                hidden: false,
                seed_check: None,
            },
        );
        set_role(&mut t, &format!("{uid}%1"), Role::Writer, 2);
        (t, hidden, HashMap::from([(uid, user)]))
    }

    fn apply_all(t: &mut Team, hidden: &Json, users: &HashMap<String, User>) -> Result<()> {
        hidden
            .as_array()
            .unwrap()
            .iter()
            .try_for_each(|h| apply_hidden(t, h, users))
    }

    #[test]
    fn hidden_chain_from_go() {
        let (mut t, hidden, users) = hidden_fixture();
        apply_all(&mut t, &hidden, &users).unwrap();
        assert_eq!(t.latest_generation(), 3);
        assert!(t.ptks[&3].hidden && t.ptks[&3].seqno == 2);
        assert_eq!(
            t.ptks[&2].sig_kid.to_hex(),
            "0120fb734089dde19bdfa4f54ae026b587ff7a4c1bf5135dea851db36b3b94e751890a"
        );
        assert_eq!(t.hidden_links.len(), 2);
    }

    #[test]
    fn hidden_chain_rejections() {
        type Mutation = fn(&mut Team, &mut Json);
        let cases: [(&str, Mutation); 6] = [
            ("signer only a reader at the parent", |t, _| {
                set_role(t, &format!("{}19%1", "22".repeat(15)), Role::Reader, 2)
            }),
            ("parent hash", |t, _| t.links[1][0] ^= 1),
            ("parent beyond the visible chain", |t, _| {
                t.links.pop();
            }),
            ("duplicate generation", |t, _| {
                let p = t.ptks[&1].clone();
                t.ptks.insert(2, p);
            }),
            ("reordered links", |_, h| {
                h.as_array_mut().unwrap().swap(0, 1)
            }),
            ("outer signature", |_, h| {
                let s = b64_decode(h[0]["s"].as_str().unwrap()).unwrap();
                let mut s = s.clone();
                s[10] ^= 1;
                h[0]["s"] = Json::from(crate::crypto::b64_encode(&s));
            }),
        ];
        for (what, f) in cases {
            let (mut t, mut hidden, users) = hidden_fixture();
            f(&mut t, &mut hidden);
            assert!(
                apply_all(&mut t, &hidden, &users).is_err(),
                "accepted: {what}"
            );
        }
        // A reverse sig from another link, with the outer re-signed by the (legitimate) signer:
        // only the reverse-sig check can catch it.
        let (mut t, mut hidden, users) = hidden_fixture();
        let dec = |h: &Json, k: &str| {
            msgpack::decode(&b64_decode(h[k].as_str().unwrap()).unwrap()).unwrap()
        };
        let ptks_of = |inner: &Value| match mget(mget(inner, "b").unwrap(), "k").unwrap() {
            Value::Array(a) => a.clone(),
            _ => unreachable!(),
        };
        let mut inner = dec(&hidden[0], "i");
        let mut k = ptks_of(&inner);
        let r = mget(&ptks_of(&dec(&hidden[1], "i"))[0], "r")
            .unwrap()
            .clone();
        mset(&mut k[0], "r", r);
        if let Value::Map(m) = &mut inner {
            mset(
                &mut m
                    .iter_mut()
                    .find(|(k, _)| k.as_str() == Some("b"))
                    .unwrap()
                    .1,
                "k",
                Value::Array(k),
            );
        }
        let inner_raw = msgpack::encode(&inner);
        let Value::Array(mut outer) = dec(&hidden[0], "o") else {
            unreachable!()
        };
        outer[3] = msgpack::bin(sha256(&inner_raw).to_vec());
        let outer_raw = msgpack::encode(&Value::Array(outer));
        let sig = SigningKey::from_seed(&[3; 32]).sign(&[SIG3_PREFIX, &outer_raw].concat());
        hidden[0]["i"] = Json::from(crate::crypto::b64_encode(&inner_raw));
        hidden[0]["o"] = Json::from(crate::crypto::b64_encode(&outer_raw));
        hidden[0]["s"] = Json::from(crate::crypto::b64_encode(&msgpack::encode(&msgpack::bin(
            sig.to_vec(),
        ))));
        let err = apply_hidden(&mut t, &hidden[0], &users)
            .unwrap_err()
            .to_string();
        assert!(err.contains("reverse signature"), "{err}");
    }

    /// The example from `teams/hidden/ratchet.go:24` (Go-encoded blinding key set).
    #[test]
    fn ratchet_blinding_from_go() {
        let keys = Json::from(
            "kYOhYoOhaMQgV2dLp8XOVd9wzL/jbWJOVsIUp7qK+oTe0HCH1K2dEeihcwKhdBGhcoKha8QgX8+MXRs5K99h5pRAYz3qNQOKkdH0lzr8WUe+xEPiYeOhcsQgHh45Qnk4qg3/4q3GMjST+e3L1MCfSwW0uISwnumP0rGhdgE=",
        );
        let m = parse_blinding_keys(&keys).unwrap();
        let r: [u8; 32] =
            hex::decode("1e1e39427938aa0dffe2adc6323493f9edcbd4c09f4b05b4b884b09ee98fd2b1")
                .unwrap()
                .try_into()
                .unwrap();
        let (seqno, id) = m[&r];
        assert_eq!(seqno, 2);
        assert_eq!(hex::encode(&id[..4]), "57674ba7");
        // A blinding that does not hash to its ratchet is refused.
        let mut raw = b64_decode(keys.as_str().unwrap()).unwrap();
        let n = raw.len();
        raw[n - 10] ^= 1;
        let bad = Json::from(crate::crypto::b64_encode(&raw));
        assert!(parse_blinding_keys(&bad).is_err());
    }

    /// Ratchets in the (Merkle-anchored) visible chain pin hidden links.
    #[test]
    fn ratchets_pin_the_hidden_chain() {
        let (_, hidden, users) = hidden_fixture();
        let applied = |ratchet_seqno: u64, flip: bool| -> Result<Team> {
            let (mut t, _, _) = hidden_fixture();
            let mut probe = hidden_fixture().0;
            apply_all(&mut probe, &hidden, &users).unwrap();
            let mut id = probe.hidden_links[(ratchet_seqno.min(2) - 1) as usize];
            if flip {
                id[0] ^= 1;
            }
            let key = [9u8; 32];
            let r = ratchet_of(&key, (id, ratchet_seqno, SEQTYPE_TEAM_HIDDEN));
            t.unblind.insert(r, (ratchet_seqno, id));
            add_ratchets(&mut t, &Json::from(vec![hex::encode(r)]))?;
            apply_all(&mut t, &hidden, &users)?;
            check_ratchets(&t)?;
            Ok(t)
        };
        assert_eq!(applied(2, false).unwrap().ratchets.len(), 1);
        assert!(applied(1, false).is_ok());
        let e = applied(2, true).unwrap_err().to_string();
        assert!(e.contains("contradicts a ratchet"), "{e}");
        let e = applied(3, false).unwrap_err().to_string();
        assert!(e.contains("withholds"), "{e}");
        // Unknown ratchets, and two ratchets for one hidden link that disagree.
        let (mut t, _, _) = hidden_fixture();
        assert!(add_ratchets(&mut t, &Json::from(vec!["00".repeat(32)])).is_err());
        let (a, b) = (([1; 32], 1, 17), ([2; 32], 1, 17));
        for (h, s, ty) in [a, b] {
            let r = ratchet_of(&[5; 32], (h, s, ty));
            t.unblind.insert(r, (s, h));
            let res = add_ratchets(&mut t, &Json::from(vec![hex::encode(r)]));
            assert_eq!(res.is_ok(), h == a.0);
        }
    }

    /// Box, prevs, seed checks and reader key masks over the hidden fixture.
    /// `boxKBFSCryptKeys`: base64 of msgpack `{v: 1, e, n}` sealing msgpack `[CryptKey]`.
    fn kbfs_keyset(key: &[u8; 32], keys: &[(i64, [u8; 32])]) -> (String, String) {
        let list = Value::Array(
            keys.iter()
                .map(|(g, k)| {
                    msgpack::map([
                        ("KeyGeneration", Value::from(*g)),
                        ("Key", msgpack::bin(k.to_vec())),
                    ])
                })
                .collect(),
        );
        let n = [4u8; 24];
        let e = crate::crypto::secretbox_seal(key, &n, &msgpack::encode(&list));
        let rec = msgpack::map([
            ("v", Value::from(1)),
            ("e", msgpack::bin(e)),
            ("n", msgpack::bin(n.to_vec())),
        ]);
        let s = crate::crypto::b64_encode(&msgpack::encode(&rec));
        let h = hex::encode(sha256(s.as_bytes()));
        (s, h)
    }

    #[test]
    fn kbfs_legacy_keys() {
        let app = [6u8; 32];
        let (set, hash) = kbfs_keyset(&app, &[(1, [1; 32]), (2, [2; 32])]);
        let keys = open_kbfs_keyset(&set, &hash, &app, 2).unwrap();
        assert_eq!(*keys[&1], [1; 32]);
        assert_eq!(*keys[&2], [2; 32]);
        // The chain's hash, the chain's last legacy generation, the team key: all checked.
        assert!(open_kbfs_keyset(&set, &"00".repeat(32), &app, 2).is_err());
        assert!(open_kbfs_keyset(&set, &hash, &app, 3).is_err());
        assert!(open_kbfs_keyset(&set, &hash, &[7; 32], 2).is_err());

        // `team.kbfs` link contents, then the server's keyset against them.
        let mut t = Team::with_test_keys(&"ab".repeat(16), &[(1, app)], &[], &[]);
        apply_kbfs(
            &mut t,
            &serde_json::json!({"tlf": {"id": "0123456789abcdef0123456789abcdef"},
                "legacy_tlf_upgrade": {"app_type": 2, "team_generation": 1,
                    "legacy_generation": 2, "encrypted_keyset_hash": hash}}),
        )
        .unwrap();
        assert!(t.kbfs_tlf_ids.contains("0123456789abcdef0123456789abcdef"));
        let up = |g: u32| {
            serde_json::json!([{"app_type": 2, "team_generation": g, "legacy_generation": 2,
                "encrypted_keyset": set}])
        };
        let got = t.open_kbfs_keys(&up(1)).unwrap();
        assert_eq!(*got[&2], [2; 32]);
        assert!(t.open_kbfs_keys(&up(2)).is_err());
        assert!(
            t.open_kbfs_keys(&serde_json::json!(null))
                .unwrap()
                .is_empty()
        );
        assert!(apply_kbfs(&mut t, &serde_json::json!({"tlf": {"id": "xyz"}})).is_err());
    }

    #[test]
    fn open_keys_with_prevs_and_masks() {
        use crate::crypto::{b64_encode, secretbox_seal};
        use crate::puk::PukRing;
        use crate::user::PukPublic;
        let seeds = [[0x10u8; 32], [0x20; 32], [0x30; 32]];
        let puk = PukKeys::from_seed(&[7; 32]);
        let mut me = User::default();
        me.puks.insert(
            1,
            PukPublic {
                generation: 1,
                sig_kid: puk.sig.kid(),
                enc_kid: puk.dh.kid(),
                seqno: 5,
                signed_by: puk.sig.kid(),
            },
        );
        let ring = PukRing {
            keys: BTreeMap::from([(1, puk.clone())]),
        };
        let sender = DhKey::from_secret(&[9; 32]);
        let nonce = [4u8; 24];
        let prev = |g: usize| {
            let n = [g as u8; 24];
            let ct = secretbox_seal(
                &team_derive(&seeds[g - 1], CTX_SECRETBOX),
                &n,
                &seeds[g - 2],
            );
            b64_encode(&msgpack::encode(&Value::Array(vec![
                1.into(),
                msgpack::bin(n.to_vec()),
                msgpack::bin(ct),
            ])))
        };
        let masks: Vec<Json> = (1..=3)
            .map(|g| serde_json::json!({"application": 2, "generation": g, "mask": b64_encode(&[g as u8; 32])}))
            .collect();
        let raw = serde_json::json!({
            "box": {
                "generation": 3,
                "per_user_key_seqno": 5,
                "sender_kid": sender.kid().to_hex(),
                "nonce": b64_encode(&nonce),
                "ctext": b64_encode(&sender.box_seal(&puk.dh.public(), &nonce, &seeds[2])),
            },
            "prevs": {"3": prev(3), "2": prev(2)},
            "reader_key_masks": masks,
        });
        let (mut t, hidden, users) = hidden_fixture();
        apply_all(&mut t, &hidden, &users).unwrap();
        t.open_keys(&raw, &me, &ring).unwrap();
        for g in 1..=3u32 {
            let mut want = *team_derive(&seeds[g as usize - 1], CTX_CHAT);
            want.iter_mut().for_each(|b| *b ^= g as u8);
            assert_eq!(t.chat_key(g).unwrap(), &want);
        }

        // A seed check that does not match the opened seeds is rejected.
        let (mut t, hidden, users) = hidden_fixture();
        apply_all(&mut t, &hidden, &users).unwrap();
        t.ptks.get_mut(&3).unwrap().seed_check = Some([0; 32]);
        assert!(
            t.open_keys(&raw, &me, &ring)
                .unwrap_err()
                .to_string()
                .contains("seed check")
        );
        // A missing CHAT mask for the latest generation is fatal; a wrong prev too.
        for mutate in [
            (|r: &mut Json| r["reader_key_masks"].as_array_mut().unwrap().truncate(2))
                as fn(&mut Json),
            |r| r["prevs"]["2"] = r["prevs"]["3"].clone(),
            |r| r["box"]["generation"] = 2.into(),
        ] {
            let (mut t, hidden, users) = hidden_fixture();
            apply_all(&mut t, &hidden, &users).unwrap();
            let mut r = raw.clone();
            mutate(&mut r);
            assert!(t.open_keys(&r, &me, &ring).is_err());
        }
    }

    #[test]
    fn implicit_membership_changes() {
        let (a, b, c) = ("aa".repeat(16), "bb".repeat(16), "cc".repeat(16));
        let mut t = Team {
            implicit: true,
            ..Default::default()
        };
        set_role(&mut t, &format!("{a}%1"), Role::Owner, 1);
        set_role(&mut t, &format!("{b}%1"), Role::Owner, 1);
        t.invites.insert(
            "i1".into(),
            Invite {
                role: Role::Owner,
                typ: "keybase".into(),
                name: format!("{c}%1"),
            },
        );
        let ok = |m: Json, done: Json| check_implicit_change(&t, &m, &done).is_ok();
        // Reset user replaced by a newer incarnation.
        assert!(ok(
            serde_json::json!({"none": [format!("{b}%1")], "owner": [format!("{b}%2")]}),
            Json::Null
        ));
        assert!(!ok(
            serde_json::json!({"none": [format!("{b}%2")], "owner": [format!("{b}%1")]}),
            Json::Null
        ));
        // Invite resolution adds exactly the invitee.
        assert!(ok(
            serde_json::json!({"owner": [format!("{c}%1")]}),
            serde_json::json!({"i1": format!("{c}%1")})
        ));
        assert!(!ok(
            serde_json::json!({"owner": [format!("{c}%1")]}),
            Json::Null
        ));
        assert!(!ok(
            serde_json::json!({"owner": [format!("{c}%1")]}),
            serde_json::json!({"nope": format!("{c}%1")})
        ));
        // Plain removals of humans are not allowed.
        assert!(!ok(
            serde_json::json!({"none": [format!("{b}%1")]}),
            Json::Null
        ));
    }

    fn fixture(name: &str) -> Json {
        let p = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    /// The live test users A and B (tests/data/live).
    fn live_users() -> HashMap<String, User> {
        ["a", "b"]
            .into_iter()
            .map(|who| {
                let them = fixture(&format!("live/lookup_{who}.json"))["them"].clone();
                let keys: std::collections::HashSet<Kid> = them["public_keys"]["all_bundles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|k| Kid::from_hex(k.as_str().unwrap()).unwrap())
                    .collect();
                let sigs = fixture(&format!("live/sigs_{who}.json"));
                let u = crate::user::verify_chain(
                    them["id"].as_str().unwrap(),
                    them["basics"]["username"].as_str().unwrap(),
                    sigs["sigs"].as_array().unwrap(),
                    &keys,
                    None,
                )
                .unwrap();
                (u.uid.clone(), u)
            })
            .collect()
    }

    /// A key rotation in a subteam by an implicit admin (A, made admin of the parent at seqno
    /// 2): fine while A is still an admin there; once demoted, the link needs a happens-before
    /// proof against the demotion's Merkle root; and it fails if A was no admin at seqno 2.
    #[test]
    fn implicit_admin_links() {
        const A: &str = "87616a9b7d025881c505a97a8558f819%1";
        let users = live_users();
        let parent = || {
            verify_team(
                &fixture("team/sub_parent.json"),
                "e9768fa927246a2025a48aca74dcd124",
                false,
                &users,
            )
            .unwrap()
        };
        let sub = |p: Team| {
            verify_team_in(
                &fixture("team/sub_implicit.json"),
                "45404ea1e0585a618430423c16af6725",
                false,
                &users,
                &[Arc::new(p)],
            )
        };
        let p = parent();
        assert_eq!(p.became_admin_at(A, 2).unwrap(), None);
        assert!(p.became_admin_at(A, 1).is_err());
        assert!(sub(p).unwrap().proofs.is_empty());

        let mut demoted = parent();
        demoted.log.get_mut(A).unwrap().push((6, Role::Writer));
        let root = MerkleRef {
            seqno: 27_934_999,
            hash_meta: [9; 32],
        };
        demoted.merkle_roots.insert(6, root);
        let t = sub(demoted).unwrap();
        assert_eq!(t.proofs.len(), 1);
        assert_eq!((t.proofs[0].seqno, t.proofs[0].root), (3, root));
        assert_eq!(t.proofs[0].link, t.links[2]);

        let mut never = parent();
        never.log.get_mut(A).unwrap()[0].1 = Role::Writer;
        assert!(sub(never).is_err());
    }

    #[test]
    fn hidden_link_signers() {
        const A: &str = "87616a9b7d025881c505a97a8558f819%1";
        let users = live_users();
        let parent = || {
            verify_team(
                &fixture("team/sub_parent.json"),
                "e9768fa927246a2025a48aca74dcd124",
                false,
                &users,
            )
            .unwrap()
        };
        let pid = "e9768fa927246a2025a48aca74dcd124".to_string();
        // Own-team pointer: an old promotion does not cover a later demotion to reader.
        let mut own = parent();
        let own_loc = (pid.clone(), 2);
        assert!(check_hidden_signer(&own, A, 3, Some(&own_loc)).unwrap().is_none());
        own.log.get_mut(A).unwrap().push((3, Role::Reader));
        assert!(check_hidden_signer(&own, A, 3, Some(&own_loc)).is_err());
        assert!(check_hidden_signer(&own, A, 3, None).is_err());

        // Ancestor pointer, demoted there since: the hidden link must be ratcheted by a
        // visible link, which then needs the happens-before proof.
        let mut demoted = parent();
        demoted.log.get_mut(A).unwrap().push((6, Role::Writer));
        let root = MerkleRef {
            seqno: 27_934_999,
            hash_meta: [9; 32],
        };
        demoted.merkle_roots.insert(6, root);
        let mut sub = Team {
            id: format!("{}25", "ab".repeat(15)),
            links: vec![[1; 32], [2; 32], [3; 32]],
            ancestors: vec![Arc::new(demoted)],
            ..Default::default()
        };
        assert!(check_hidden_signer(&sub, A, 2, Some(&own_loc)).is_err());
        sub.ratchet_links.insert(1, 3);
        sub.ratchet_links.insert(2, 2);
        let p = check_hidden_signer(&sub, A, 2, Some(&own_loc)).unwrap().unwrap();
        assert_eq!((p.seqno, p.link, p.root), (2, [2; 32], root));
    }

    /// Go's team chain from 2017 (`teamChain1` in go/teams/chain_test.go): five-element outer
    /// links, and at seqno 2 a stubbed `team.new_subteam` that keeps its `sig`.
    #[test]
    fn stubbed_link_with_its_signature_from_go() {
        let raw = fixture("team/go_stubbed_2017.json");
        assert!(raw["chain"][1]["sig"].is_string() && raw["chain"][1]["payload_json"].is_null());
        let user = |uid: &str, kid: &str| {
            let kid = Kid::from_hex(kid).unwrap();
            let mut u = User {
                uid: uid.into(),
                username: "t".into(),
                eldest: Some(kid.clone()),
                subchain_start: 1,
                ..Default::default()
            };
            let info = crate::user::KeyInfo {
                kid: kid.clone(),
                sibkey: true,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: 0,
                revoked_at: None,
            };
            u.keys.insert(kid, info);
            (uid.to_string(), u)
        };
        let users = HashMap::from([
            user("5bf82de4331b50b32cbbcfeadc2f3119", "01207b03d4805697bc08c75810b80674f349d313de2cd8cbcf555fee2b8e1d8d94c90a"),
            user("4bf92804c02fb7d2cd36a6d420d6f619", "01204ea7e1b469a6386862c4cc3d62c1c8ae6ae4d2dc6764133803f86a4b58166f350a"),
        ]);
        let t = verify_team(&raw, "64d27654bef64bdb3d78d84f186c4224", false, &users).unwrap();
        assert_eq!((t.links.len(), t.latest_generation()), (3, 2));
        assert!(t.has_subteams);
        // The stub's outer link is still bound by the next link's prev.
        let mut bad = raw.clone();
        let sig = bad["chain"][1]["sig"].as_str().unwrap().to_string();
        bad["chain"][1]["sig"] = Json::from(raw["chain"][2]["sig"].as_str().unwrap());
        assert!(verify_team(&bad, "64d27654bef64bdb3d78d84f186c4224", false, &users).is_err());
        assert_ne!(sig, bad["chain"][1]["sig"].as_str().unwrap());
        // A payload or signature that is not a string is not a stub.
        for (key, value) in [("payload_json", serde_json::json!({})), ("payload_json", serde_json::json!(false)), ("sig", serde_json::json!(5))] {
            let mut bad = raw.clone();
            bad["chain"][1][key] = value;
            let e = verify_team(&bad, "64d27654bef64bdb3d78d84f186c4224", false, &users).unwrap_err();
            assert!(e.to_string().contains(&format!("bad {key}")), "{e}");
        }
    }

    #[test]
    fn team_names() {
        assert_eq!(parse_team_name("Ab_c.d2").unwrap(), vec!["ab_c", "d2"]);
        for bad in ["a", "ab..cd", "_ab", "ab.c", "ab-c", "abcdefghijklmnopq"] {
            assert!(parse_team_name(bad).is_err(), "{bad}");
        }
        assert!(parse_team_name(&format!("{IMPLICIT_PREFIX}00ff")).is_ok());
    }

    #[test]
    fn roles_ordered_by_privilege() {
        assert!(Role::RestrictedBot < Role::Bot && Role::Bot < Role::Reader);
        assert!(Role::Writer < Role::Admin && Role::Admin < Role::Owner);
    }
}
