//! Team administration (docs/protocol/teams.md §8): creating root teams, adding and removing
//! members, changing roles and leaving, as Go's `teams/create.go` (`CreateRootTeam`,
//! `makeSigAndPostRootTeam`) and `teams/teams.go` (`ChangeMembershipWithOptions`,
//! `recipientBoxes`, `rotateBoxes`, `Leave`) build them.
//!
//! Every key box goes to a per-user key picked by [`crate::user::box_recipient`] from a fresh,
//! Merkle-anchored load of the recipient, and a removal always rotates the per-team key (a new
//! generation in the visible `change_membership` link, as Go does; Go only uses hidden-chain
//! rotations for explicit rotations, not for membership changes), boxed for every remaining
//! member ([`Team::box_recipients`]). Links are signed by the session's device key.

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{
    DhKey, SigningKey, b64_decode, b64_encode, random_bytes, secretbox_seal, sha256, team_derive,
};
use crate::error::{Error, Result};
use crate::impteam::{ADMIN_FRESHNESS, Signer};
use crate::merkle::{Merkle, Root};
use crate::msgpack::{self, Value};
use crate::team::{
    CTX_DH, CTX_EDDSA, Role, SEQTYPE_SEMIPRIVATE, SEQTYPE_TEAM_HIDDEN, Team, ratchet_of,
    root_team_id,
};
use crate::user::{LinkId, PukPublic, User, UserSource, box_recipient};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::time::Duration;
use zeroize::Zeroizing;

/// `libkb.SigExpireIn`: 16 years.
const SIG_EXPIRE_IN: i64 = 16 * 365 * 24 * 3600;
/// Outer link types (`SigchainV2Type*`).
pub(crate) const LINK_TYPE_TEAM_ROOT: i64 = 33;
const LINK_TYPE_CHANGE_MEMBERSHIP: i64 = 35;
const LINK_TYPE_ROTATE_KEY: i64 = 36;
const LINK_TYPE_LEAVE: i64 = 37;
/// `SharedTeamKeyBoxVersion1`.
const BOX_VERSION: u64 = 1;
/// `downgrade/team` leases name a Merkle seqno the link's root must reach.
const LEASE_ROOT_ATTEMPTS: usize = 10;
const LEASE_ROOT_DELAY: Duration = Duration::from_secs(1);

fn team_err(m: impl std::fmt::Display) -> Error {
    Error::Team(m.to_string())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The JSON key of a role in a link's `members` section.
pub fn role_key(r: Role) -> &'static str {
    match r {
        Role::Owner => "owner",
        Role::Admin => "admin",
        Role::Writer => "writer",
        Role::Reader => "reader",
        Role::Bot => "bot",
        Role::RestrictedBot => "restricted_bot",
        Role::None => "none",
    }
}

/// A role a member can be given here (bots are not supported).
pub fn parse_role(s: &str) -> Result<Role> {
    Ok(match s.trim().to_lowercase().as_str() {
        "owner" => Role::Owner,
        "admin" => Role::Admin,
        "writer" => Role::Writer,
        "reader" => Role::Reader,
        r => {
            return Err(team_err(format!(
                "unknown role {r:?} (owner, admin, writer, reader)"
            )));
        }
    })
}

/// Check and normalize (lowercase) a root team name (`TeamNameFromString` for one part:
/// 2-16 characters, letters, digits and single underscores, not starting with one).
pub fn check_team_name(name: &str) -> Result<String> {
    let n = name.trim().to_lowercase();
    if n.contains('.') {
        return Err(team_err("subteams are not supported"));
    }
    if !(2..=16).contains(&n.len()) {
        return Err(team_err(
            "team names must be between 2 and 16 characters long",
        ));
    }
    let b = n.as_bytes();
    let ok = b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && b[0] != b'_'
        && !n.contains("__");
    if !ok {
        return Err(team_err(
            "team names must be letters (a-z), numbers, and underscores; they can't start with \
             an underscore or use double underscores",
        ));
    }
    Ok(n)
}

/// The Merkle root as a link's `body.merkle_root` (`MerkleRoot.ToSigJSON`).
pub(crate) fn root_json(root: &Root) -> Json {
    json!({
        "ctime": root.ctime,
        "hash": hex::encode(root.root_hash),
        "hash_meta": hex::encode(root.hash_meta),
        "seqno": root.seqno,
    })
}

/// The inner JSON of a v2 team link signed by us (`ProofMetadata.ToJSON` + `body.team`).
pub(crate) fn link_json(
    s: &Signer,
    root: &Root,
    ctime: i64,
    typ: &str,
    seqno: u64,
    prev: Option<&LinkId>,
    team: Json,
) -> Result<Json> {
    let eldest =
        s.me.eldest
            .as_ref()
            .ok_or_else(|| team_err("our account has no eldest key"))?;
    if !s.me.is_active_sibkey(&s.sig.kid()) || !s.me.is_active_subkey(&s.dh.kid()) {
        return Err(team_err("our device keys are not live keys of our account"));
    }
    Ok(json!({
        "body": {
            "key": {
                "eldest_kid": eldest.to_hex(),
                "host": "keybase.io",
                "kid": s.sig.kid().to_hex(),
                "uid": s.me.uid,
                "username": s.me.username,
            },
            "merkle_root": root_json(root),
            "team": team,
            "type": typ,
            "version": 2,
        },
        "client": {"name": crate::CLIENT_NAME, "version": crate::version()},
        "ctime": ctime,
        "expire_in": SIG_EXPIRE_IN,
        "prev": prev.map(hex::encode),
        "seq_type": SEQTYPE_SEMIPRIVATE,
        "seqno": seqno,
        "tag": "signature",
    }))
}

/// A signed v2 link: the exact inner JSON and the armored outer signature.
pub(crate) struct Signed {
    pub inner: String,
    pub sig: String,
    /// `sha256(outer)`: the link id the chain will hold.
    pub link_id: LinkId,
}

/// A team link we posted: where the chain must hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Posted {
    pub seqno: u64,
    pub link_id: LinkId,
}

/// A built team post and the link it adds.
pub struct Built {
    pub payload: Json,
    pub link: Posted,
}

/// Sign a team link. With `ptk`, the per-team signing key first signs the link with
/// `per_team_key.reverse_sig: null` and its signature is put there (`SignJSON`); then the device
/// key signs the outer link `[2, seqno, prev, sha256(inner), type, seqtype, false]`.
pub(crate) fn sign_link(
    s: &Signer,
    mut link: Json,
    ptk: Option<&SigningKey>,
    outer_type: i64,
) -> Result<Signed> {
    if let Some(k) = ptk {
        link["body"]["team"]["per_team_key"]["reverse_sig"] = Json::Null;
        let before = serde_json::to_string(&link)?;
        let reverse = k.sign_info_v0(before.as_bytes()).to_armored();
        link["body"]["team"]["per_team_key"]["reverse_sig"] = Json::from(reverse);
    }
    let seqno = link["seqno"]
        .as_u64()
        .ok_or_else(|| team_err("link without seqno"))?;
    let prev = match link["prev"].as_str() {
        Some(p) => {
            let b = hex::decode(p).map_err(team_err)?;
            msgpack::bin(b)
        }
        None => Value::Nil,
    };
    let inner = serde_json::to_string(&link)?;
    let outer = msgpack::encode(&Value::Array(vec![
        2.into(),
        seqno.into(),
        prev,
        msgpack::bin(sha256(inner.as_bytes()).to_vec()),
        outer_type.into(),
        SEQTYPE_SEMIPRIVATE.into(),
        false.into(),
    ]));
    let sig = s.sig.sign_info_v0(&outer).to_armored();
    Ok(Signed {
        inner,
        sig,
        link_id: sha256(&outer),
    })
}

/// A new per-team key generation: its seed and derived key pairs.
pub(crate) struct NewKey {
    pub seed: Zeroizing<[u8; 32]>,
    pub generation: u32,
    pub sig: SigningKey,
    pub enc: DhKey,
}

impl NewKey {
    pub fn generate(generation: u32) -> NewKey {
        let seed = Zeroizing::new(random_bytes::<32>());
        let sig = SigningKey::from_seed(&team_derive(&seed, CTX_EDDSA));
        let enc = DhKey::from_secret(&team_derive(&seed, CTX_DH));
        NewKey {
            seed,
            generation,
            sig,
            enc,
        }
    }

    /// The link's `per_team_key` section (`reverse_sig` filled in by [`sign_link`]).
    pub fn section(&self) -> Json {
        json!({
            "encryption_kid": self.enc.kid().to_hex(),
            "generation": self.generation,
            "reverse_sig": null,
            "signing_kid": self.sig.kid().to_hex(),
        })
    }
}

/// Seed boxes for the `sig/multi` post (`PerTeamSharedSecretBoxes`) and the hex SHA-256 of
/// their public summary (the link's `box_summary_hash`).
pub(crate) struct Boxes {
    pub json: Json,
    pub summary_hash: String,
}

/// Box `seed` (generation `generation`) for every recipient (uid -> per-user key) with our
/// device DH key: one random 20-byte nonce prefix, counter 0 for the sealed previous seed (on a
/// rotation), recipients from 1 (`SharedSecretBoxes` / `RotateSharedSecretBoxes`).
pub(crate) fn seal_boxes(
    dh: &DhKey,
    seed: &[u8; 32],
    generation: u32,
    recipients: &BTreeMap<String, PukPublic>,
    prev_seed: Option<&[u8; 32]>,
) -> Result<Boxes> {
    if recipients.is_empty() {
        return Err(team_err("no key box recipients"));
    }
    let prefix: [u8; 20] = random_bytes();
    let nonce = |counter: u32| {
        let mut n = [0u8; 24];
        n[..20].copy_from_slice(&prefix);
        n[20..].copy_from_slice(&counter.to_be_bytes());
        n
    };
    let prev = match prev_seed {
        Some(old) => {
            let key = team_derive(seed, b"Keybase-Derived-Team-NaCl-SecretBox-1");
            let n = nonce(0);
            let sealed = secretbox_seal(&key, &n, old);
            let v = Value::Array(vec![
                1.into(),
                msgpack::bin(n.to_vec()),
                msgpack::bin(sealed),
            ]);
            Json::from(b64_encode(&msgpack::encode(&v)))
        }
        None => Json::Null,
    };
    let mut boxes = serde_json::Map::new();
    let mut summary = Vec::new();
    for (i, (uid, puk)) in recipients.iter().enumerate() {
        let counter = i as u32 + 1;
        let to = puk
            .enc_kid
            .nacl_public(crate::crypto::KID_TYPE_DH)
            .ok_or_else(|| team_err("per-user key is not a DH key"))?;
        let ctext = dh.box_seal(&to, &nonce(counter), seed);
        let b = Value::Array(vec![
            BOX_VERSION.into(),
            puk.seqno.into(),
            counter.into(),
            msgpack::bin(ctext),
        ]);
        boxes.insert(uid.clone(), Json::from(b64_encode(&msgpack::encode(&b))));
        summary.push((Value::from(uid.clone()), Value::from(puk.seqno)));
    }
    // Box public summary: canonical msgpack map uid -> PUK seqno (`boxPublicSummary`).
    let summary = msgpack::encode(&Value::Map(summary));
    Ok(Boxes {
        json: json!({
            "generation": generation,
            "encrypting_kid": dh.kid().to_hex(),
            "nonce": b64_encode(&prefix),
            "prev": prev,
            "boxes": boxes,
            "public_summary": b64_encode(&summary),
        }),
        summary_hash: hex::encode(sha256(&summary)),
    })
}

/// A blinded ratchet of the team's hidden-chain tail (`hidden.MakeRatchet`): the hex ratchet for
/// the link's `ratchets` and the base64 `ratchet_blinding_keys` for the post. `None` without a
/// hidden chain.
pub(crate) fn make_ratchet(t: &Team) -> Option<(String, String)> {
    let h = *t.hidden_links.last()?;
    let s = t.hidden_links.len() as u64;
    let key: [u8; 32] = random_bytes();
    let r = ratchet_of(&key, (h, s, SEQTYPE_TEAM_HIDDEN));
    let obj = msgpack::map([
        (
            "b",
            msgpack::map([
                ("h", msgpack::bin(h.to_vec())),
                ("s", Value::from(s)),
                ("t", Value::from(SEQTYPE_TEAM_HIDDEN)),
            ]),
        ),
        (
            "r",
            msgpack::map([
                ("k", msgpack::bin(key.to_vec())),
                ("r", msgpack::bin(r.to_vec())),
            ]),
        ),
        ("v", Value::from(1)),
    ]);
    Some((
        hex::encode(r),
        b64_encode(&msgpack::encode(&Value::Array(vec![obj]))),
    ))
}

/// A `sig/multi` item (`SigMultiItem`; Go leaves `version` 0 for team change links).
fn sig_item(
    s: &Signer,
    typ: &str,
    team_id: &str,
    signed: &Signed,
    ptk: Option<(&str, &str)>,
    version: u64,
) -> Json {
    let mut item = json!({
        "sig": signed.sig,
        "signing_kid": s.sig.kid().to_hex(),
        "type": typ,
        "seq_type": SEQTYPE_SEMIPRIVATE,
        "sig_inner": signed.inner,
        "team_id": team_id,
        "version": version,
    });
    if let Some((enc, sig)) = ptk {
        item["public_keys"] = json!({"encryption": enc, "signing": sig});
    }
    item
}

// ---------------------------------------------------------------------------------------------
// Creating a root team

/// The `sig/multi` body creating root team `name` with us as its only owner (`CreateRootTeam`):
/// generation 1 boxed for our own latest per-user key. Returns (team id, payload).
pub fn build_root_team(s: &Signer, root: &Root, name: &str, ctime: i64) -> Result<(String, Json)> {
    let name = check_team_name(name)?;
    let team_id = root_team_id(&name, false);
    let uv = format!("{}%{}", s.me.uid, s.me.subchain_start);
    let puk = box_recipient(s.me, &uv)
        .map_err(|_| team_err("can't create a new team without a per-user key"))?;
    let key = NewKey::generate(1);
    let boxes = seal_boxes(
        s.dh,
        &key.seed,
        1,
        &BTreeMap::from([(s.me.uid.clone(), puk.clone())]),
        None,
    )?;
    // A named team: `is_implicit`/`is_public` are false and omitted, so are invites/settings.
    let section = json!({
        "box_summary_hash": boxes.summary_hash,
        "id": team_id,
        "members": {
            "admin": [],
            "bot": [],
            "owner": [uv],
            "reader": [],
            "restricted_bot": [],
            "writer": [],
        },
        "name": name,
        "per_team_key": key.section(),
    });
    let link = link_json(s, root, ctime, "team.root", 1, None, section)?;
    let signed = sign_link(s, link, Some(&key.sig), LINK_TYPE_TEAM_ROOT)?;
    let (enc, sig) = (key.enc.kid().to_hex(), key.sig.kid().to_hex());
    let item = sig_item(s, "team.root", &team_id, &signed, Some((&enc, &sig)), 2);
    Ok((team_id, json!({"sigs": [item], "per_team_key": boxes.json})))
}

/// Create root team `name` with us as its owner and post it. Returns the team id.
pub async fn create_team(api: &Api, merkle: &Merkle, s: &Signer<'_>, name: &str) -> Result<String> {
    let root = merkle.root(api, ADMIN_FRESHNESS).await?;
    let (id, payload) = build_root_team(s, &root, name, now())?;
    api.post_json("sig/multi", &payload, Auth::Required, &[SC_OK])
        .await?;
    Ok(id)
}

// ---------------------------------------------------------------------------------------------
// Membership changes

/// A membership change: user versions per new role (`Role::None` removes).
#[derive(Clone, Debug, Default)]
pub struct Change {
    pub set: BTreeMap<String, Role>,
}

/// What a change needs besides the team: fresh loads of every non-removal target and key box
/// recipient (uid -> user) and, if the server granted one, the downgrade lease.
pub struct Prepared<'a> {
    pub users: &'a HashMap<String, User>,
    pub lease: Option<&'a str>,
}

/// A role assignment concerns the current incarnation even when it needs no key box. A
/// removal may deliberately target an obsolete membership, so it needs no current match.
fn check_assigned_members(c: &Change, users: &HashMap<String, User>) -> Result<()> {
    for (uv, role) in &c.set {
        if *role == Role::None {
            continue;
        }
        let uid = uv.split('%').next().unwrap_or(uv);
        let u = users.get(uid).ok_or_else(|| team_err(format!("member {uv} not loaded")))?;
        if u.eldest.is_none() || format!("{}%{}", u.uid, u.subchain_start) != *uv {
            return Err(team_err(format!(
                "{}'s account no longer matches {uv}; refresh the members and try again",
                u.username
            )));
        }
    }
    Ok(())
}

/// Who must hold a downgrade lease for this change (`getDowngradedUsers`): removed members and
/// admins/owners demoted below admin. Uids.
pub fn downgraded(t: &Team, c: &Change) -> Vec<String> {
    c.set
        .iter()
        .filter(|(uv, role)| {
            **role == Role::None || (**role < Role::Admin && t.role(uv) >= Role::Admin)
        })
        .map(|(uv, _)| uv.split('%').next().unwrap_or(uv).to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Check that we (`me`, a fresh load) may make this change, as the chain player will: admins
/// and owners change memberships, and only owners add, remove or demote owners.
pub fn check_change(t: &Team, me: &User, c: &Change) -> Result<String> {
    let my_uv = format!("{}%{}", me.uid, me.subchain_start);
    let mine = t.role(&my_uv);
    if admin_location(t, &my_uv).is_none() {
        return Err(team_err(format!(
            "only admins and owners can change {}'s members (you are {})",
            t.name,
            role_name(mine)
        )));
    }
    if t.is_subteam() && c.set.values().any(|r| *r == Role::Owner) {
        return Err(team_err("subteams have no owners (make them admins)"));
    }
    if c.set.is_empty() {
        return Err(team_err("nothing to change"));
    }
    if t.implicit {
        return Err(team_err(
            "implicit teams (1:1 and group chats) are not managed here",
        ));
    }
    for (uv, role) in &c.set {
        let uid = uv.split('%').next().unwrap_or(uv);
        if mine != Role::Owner && (*role == Role::Owner || t.role(uv) == Role::Owner) {
            return Err(team_err("only owners can add, remove or change owners"));
        }
        // Bots are not supported either way: a restricted bot holds no key box, so promoting
        // one would need boxes we do not make.
        if matches!(role, Role::Bot | Role::RestrictedBot)
            || matches!(t.role(uv), Role::Bot | Role::RestrictedBot)
        {
            return Err(team_err("bots are not supported"));
        }
        // New admins and owners are implicit admins of every subteam and need its keys boxed
        // too (`implicitAdminBoxes`); subteams are not supported, so refuse.
        if *role >= Role::Admin && t.role(uv) < Role::Admin && t.has_subteams {
            return Err(team_err(format!(
                "{} has subteams: adding admins or owners is not supported here",
                t.name
            )));
        }
        if *role != Role::None
            && t.members
                .keys()
                .any(|m| m != uv && m.split('%').next() == Some(uid))
        {
            return Err(team_err(format!(
                "{uv}: an older incarnation of this user is a member (reset users are not supported)"
            )));
        }
        if *role == Role::None && t.role(uv) == Role::None {
            return Err(team_err(format!("{uv} is not a member")));
        }
    }
    let owners_left = t
        .members
        .iter()
        .filter(|(uv, r)| match c.set.get(*uv) {
            Some(new) => *new == Role::Owner,
            None => **r == Role::Owner,
        })
        .count()
        + c.set
            .iter()
            .filter(|(uv, r)| **r == Role::Owner && !t.members.contains_key(*uv))
            .count();
    if owners_left == 0 && !t.is_subteam() {
        return Err(team_err("a team must keep at least one owner"));
    }
    Ok(my_uv)
}

/// Where our admin power over `t` comes from, for a link's `body.team.admin`: our own latest
/// promotion to admin or owner in `t`, else (an implicit admin of a subteam) the latest in the
/// nearest ancestor where we are an admin (`getAdminPermission`).
pub fn admin_location(t: &Team, my_uv: &str) -> Option<(String, u64)> {
    if let Some((s, r)) = t.last_role_change(my_uv)
        && r >= Role::Admin
    {
        return Some((t.id.clone(), s));
    }
    t.implicit_admins()
        .into_iter()
        .find(|(uv, _, _)| uv == my_uv)
        .map(|(_, a, at)| (a.id.clone(), at))
}

/// A subteam's implicit admins (admins and owners of its ancestors), who must get every new
/// key generation (`rotateBoxes`: "rotate needs to be keyed for all admins above it").
pub fn implicit_admin_uvs(t: &Team) -> Vec<String> {
    t.implicit_admins()
        .into_iter()
        .map(|(uv, _, _)| uv)
        .collect()
}

pub fn role_name(r: Role) -> &'static str {
    match r {
        Role::None => "not a member",
        r => role_key(r),
    }
}

/// Build the `team.change_membership` post (`changeMembershipSection` + `sigPayload`):
/// - with a removal, a new per-team key generation boxed for every remaining and new member
///   (excluding restricted bots), with the previous seed sealed under it;
/// - else new members get boxes of the current generation; a pure role change has none.
///
/// `p.users` must hold fresh, Merkle-anchored loads of every non-removal target and recipient
/// (key recipients checked with [`box_recipient`]); `t` must be freshly loaded with its keys open.
pub fn build_change(
    s: &Signer,
    t: &Team,
    root: &Root,
    ctime: i64,
    c: &Change,
    p: &Prepared,
) -> Result<Built> {
    let my_uv = check_change(t, s.me, c)?;
    check_assigned_members(c, p.users)?;
    let (admin_team, admin_seqno) =
        admin_location(t, &my_uv).ok_or_else(|| team_err("we are not an admin of this team"))?;
    let mut members = serde_json::Map::new();
    for role in [
        Role::Owner,
        Role::Admin,
        Role::Writer,
        Role::Reader,
        Role::None,
    ] {
        let uvs: Vec<&String> = c
            .set
            .iter()
            .filter(|(_, r)| **r == role)
            .map(|(uv, _)| uv)
            .collect();
        if !uvs.is_empty() {
            members.insert(role_key(role).into(), json!(uvs));
        }
    }
    let mut section = json!({
        "admin": {"seq_type": SEQTYPE_SEMIPRIVATE, "seqno": admin_seqno, "team_id": admin_team},
        "id": t.id,
        "members": members,
    });
    let ratchet = make_ratchet(t);
    if let Some((r, _)) = &ratchet {
        section["ratchets"] = json!([r]);
    }
    let generation = t.latest_generation();
    let current = t
        .seed(generation)
        .ok_or_else(|| team_err("the team's keys are not open"))?;
    let recipient = |uv: &str| -> Result<(String, PukPublic)> {
        let uid = uv.split('%').next().unwrap_or(uv);
        let u = p
            .users
            .get(uid)
            .ok_or_else(|| team_err(format!("recipient {uv} not loaded")))?;
        Ok((uid.to_string(), box_recipient(u, uv)?.clone()))
    };
    let removing: BTreeSet<String> = c
        .set
        .iter()
        .filter(|(_, r)| **r == Role::None)
        .map(|(uv, _)| uv.clone())
        .collect();
    let added: Vec<&String> = c
        .set
        .iter()
        .filter(|(uv, r)| **r != Role::None && !t.members.contains_key(*uv))
        .map(|(uv, _)| uv)
        .collect();
    let (boxes, new_key) = if !removing.is_empty() {
        // Rotate: all remaining members (fresh loads) plus the new ones.
        let mut recipients: BTreeMap<String, PukPublic> = t
            .box_recipients(&removing, p.users)?
            .into_iter()
            .map(|(uv, k)| (uv.split('%').next().unwrap_or(&uv).to_string(), k))
            .collect();
        for uv in added.iter().copied() {
            let (uid, k) = recipient(uv)?;
            recipients.insert(uid, k);
        }
        // Ancestor admins whose accounts were verifiably reset get no box (Go's `loadGroup`).
        for uv in implicit_admin_uvs(t) {
            let uid = uv.split('%').next().unwrap_or(&uv).to_string();
            let u = p
                .users
                .get(&uid)
                .ok_or_else(|| team_err(format!("recipient {uv} not loaded")))?;
            if let Some(k) = crate::user::box_recipient_unless_reset(u, &uv)? {
                recipients.insert(uid, k.clone());
            }
        }
        let key = NewKey::generate(generation + 1);
        let b = seal_boxes(s.dh, &key.seed, key.generation, &recipients, Some(current))?;
        section["per_team_key"] = key.section();
        (Some(b), Some(key))
    } else if !added.is_empty() {
        let recipients = added
            .iter()
            .map(|uv| recipient(uv))
            .collect::<Result<BTreeMap<_, _>>>()?;
        (
            Some(seal_boxes(s.dh, current, generation, &recipients, None)?),
            None,
        )
    } else {
        (None, None)
    };
    if let Some(b) = &boxes {
        section["box_summary_hash"] = Json::from(b.summary_hash.clone());
    }
    let prev = t.links.last();
    let link = link_json(
        s,
        root,
        ctime,
        "team.change_membership",
        t.links.len() as u64 + 1,
        prev,
        section,
    )?;
    let signed = sign_link(
        s,
        link,
        new_key.as_ref().map(|k| &k.sig),
        LINK_TYPE_CHANGE_MEMBERSHIP,
    )?;
    // `public_keys` names the team's current (or new) key pair (`sigTeamItemRaw`).
    let (enc, sig) = match &new_key {
        Some(k) => (k.enc.kid().to_hex(), k.sig.kid().to_hex()),
        None => {
            let k = t
                .ptks
                .get(&generation)
                .ok_or_else(|| team_err("no current per-team key"))?;
            (k.enc_kid.to_hex(), k.sig_kid.to_hex())
        }
    };
    let item = sig_item(
        s,
        "team.change_membership",
        &t.id,
        &signed,
        Some((&enc, &sig)),
        0,
    );
    let mut payload = json!({"sigs": [item]});
    if let Some(b) = boxes {
        payload["per_team_key"] = b.json;
    }
    if let Some(l) = p.lease {
        payload["downgrade_lease_id"] = Json::from(l);
    }
    if let Some((_, keys)) = ratchet {
        payload["ratchet_blinding_keys"] = Json::from(keys);
    }
    Ok(Built {
        payload,
        link: Posted {
            seqno: t.links.len() as u64 + 1,
            link_id: signed.link_id,
        },
    })
}

/// Build a visible key rotation (`team.rotate_key`, Go's `Team.rotate` with
/// `RotationType_VISIBLE`): a new generation, the previous seed sealed under it, boxed for
/// every current member except restricted bots plus a subteam's implicit admins
/// (`rotateBoxes`), from fresh loads in `p`. Writers and up may rotate (`chain.go`); an admin
/// (explicit or implicit) names their admin location.
pub fn build_rotate(s: &Signer, t: &Team, root: &Root, ctime: i64, p: &Prepared) -> Result<Built> {
    let my_uv = format!("{}%{}", s.me.uid, s.me.subchain_start);
    let admin = admin_location(t, &my_uv);
    if admin.is_none() && t.role(&my_uv) < Role::Writer {
        return Err(team_err(format!(
            "only writers and up may rotate the key of {}",
            t.name
        )));
    }
    if t.public {
        return Err(team_err("rotating a public team's key is not supported"));
    }
    let mut section = json!({"id": t.id});
    if t.implicit {
        section["is_implicit"] = Json::from(true);
    }
    if let Some((team, seqno)) = admin {
        section["admin"] = json!({"seq_type": SEQTYPE_SEMIPRIVATE, "seqno": seqno, "team_id": team});
    }
    let ratchet = make_ratchet(t);
    if let Some((r, _)) = &ratchet {
        section["ratchets"] = json!([r]);
    }
    let generation = t.latest_generation();
    let current = t
        .seed(generation)
        .ok_or_else(|| team_err("the team's keys are not open"))?;
    let mut recipients: BTreeMap<String, PukPublic> = t
        .box_recipients(&BTreeSet::new(), p.users)?
        .into_iter()
        .map(|(uv, k)| (uv.split('%').next().unwrap_or(&uv).to_string(), k))
        .collect();
    for uv in implicit_admin_uvs(t) {
        let uid = uv.split('%').next().unwrap_or(&uv).to_string();
        let u = p
            .users
            .get(&uid)
            .ok_or_else(|| team_err(format!("recipient {uv} not loaded")))?;
        if let Some(k) = crate::user::box_recipient_unless_reset(u, &uv)? {
            recipients.insert(uid, k.clone());
        }
    }
    let key = NewKey::generate(generation + 1);
    let boxes = seal_boxes(s.dh, &key.seed, key.generation, &recipients, Some(current))?;
    section["per_team_key"] = key.section();
    section["box_summary_hash"] = Json::from(boxes.summary_hash.clone());
    let link = link_json(
        s,
        root,
        ctime,
        "team.rotate_key",
        t.links.len() as u64 + 1,
        t.links.last(),
        section,
    )?;
    let signed = sign_link(s, link, Some(&key.sig), LINK_TYPE_ROTATE_KEY)?;
    let (enc, sig) = (key.enc.kid().to_hex(), key.sig.kid().to_hex());
    let item = sig_item(s, "team.rotate_key", &t.id, &signed, Some((&enc, &sig)), 0);
    let mut payload = json!({"sigs": [item], "per_team_key": boxes.json});
    if let Some((_, keys)) = ratchet {
        payload["ratchet_blinding_keys"] = Json::from(keys);
    }
    Ok(Built {
        payload,
        link: Posted {
            seqno: t.links.len() as u64 + 1,
            link_id: signed.link_id,
        },
    })
}

/// Build the `team.leave` post (`Team.Leave`): no keys change (the server has someone rotate
/// later), only the ratchet.
pub fn build_leave(s: &Signer, t: &Team, root: &Root, ctime: i64) -> Result<Built> {
    let mut section = json!({"id": t.id});
    let ratchet = make_ratchet(t);
    if let Some((r, _)) = &ratchet {
        section["ratchets"] = json!([r]);
    }
    let link = link_json(
        s,
        root,
        ctime,
        "team.leave",
        t.links.len() as u64 + 1,
        t.links.last(),
        section,
    )?;
    let signed = sign_link(s, link, None, LINK_TYPE_LEAVE)?;
    let item = sig_item(s, "team.leave", &t.id, &signed, None, 0);
    let mut payload = json!({"permanent": false, "sigs": [item]});
    if let Some((_, keys)) = ratchet {
        payload["ratchet_blinding_keys"] = Json::from(keys);
    }
    Ok(Built {
        payload,
        link: Posted {
            seqno: t.links.len() as u64 + 1,
            link_id: signed.link_id,
        },
    })
}

// ---------------------------------------------------------------------------------------------
// Posting

/// Where verified users come from: cached loads for display, fresh ones for membership writes.
pub trait Loader: UserSource {
    /// A fresh (uncached) Merkle-anchored load of `uid`, checked against its TOFU pin.
    fn fresh_uid(&self, uid: &str) -> impl Future<Output = Result<User>> + Send;
    /// A fresh load of `username`.
    fn fresh_name(&self, username: &str) -> impl Future<Output = Result<User>> + Send;
    /// Durably record link `p` of team `team_id`, the exact post carrying it and what it
    /// does (`intent`, to rebuild it), as pending, right before it is posted.
    fn pending(
        &self,
        team_id: &str,
        p: &Posted,
        payload: &Json,
        intent: &Intent,
    ) -> impl Future<Output = Result<()>> + Send;
    /// The server definitively rejected pending link `p`: forget it.
    fn rejected(&self, team_id: &str, p: &Posted) -> impl Future<Output = Result<()>> + Send;
}

/// Post a built link, recording it as pending first. A definitive rejection by the server
/// clears it; anything else (transport failure, cancellation, success) leaves it to be
/// reconciled against the next Merkle-anchored load of the team.
/// What a posted link does, so it can be rebuilt (fresh recipients, boxes, lease) if its post
/// is stuck.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    /// Membership change: user version -> new role (`role_key`, `none` removes).
    Change(BTreeMap<String, String>),
    Leave,
    /// A key rotation (no membership change).
    Rotate,
}

impl Intent {
    pub fn of(c: &Change) -> Intent {
        Intent::Change(
            c.set
                .iter()
                .map(|(uv, r)| (uv.clone(), role_key(*r).to_string()))
                .collect(),
        )
    }

    /// The membership change this intent describes (`None` for a leave).
    pub fn change(&self) -> Result<Option<Change>> {
        match self {
            Intent::Leave | Intent::Rotate => Ok(None),
            Intent::Change(m) => Ok(Some(Change {
                set: m
                    .iter()
                    .map(|(uv, r)| {
                        let role = if r == "none" {
                            Role::None
                        } else {
                            parse_role(r)?
                        };
                        Ok((uv.clone(), role))
                    })
                    .collect::<Result<_>>()?,
            })),
        }
    }
}

async fn post_link(
    api: &Api,
    loader: &impl Loader,
    team_id: &str,
    built: Built,
    intent: Intent,
) -> Result<Posted> {
    loader
        .pending(team_id, &built.link, &built.payload, &intent)
        .await?;
    match repost(api, &built.payload).await {
        Ok(()) => Ok(built.link),
        Err(e) if crate::provision::is_rejection(&e) => {
            loader.rejected(team_id, &built.link).await?;
            Err(e)
        }
        Err(e) => Err(e),
    }
}

/// The key box recipients of a recorded post: uid -> the PUK seqno its box is sealed to.
pub fn stored_box_recipients(payload: &Json) -> Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    let Some(boxes) = payload["per_team_key"]["boxes"].as_object() else {
        return Ok(out);
    };
    for (uid, b) in boxes {
        let raw = b64_decode(b.as_str().ok_or_else(|| team_err("bad stored box"))?)?;
        let v = msgpack::decode(&raw)?;
        let seqno = match &v {
            Value::Array(a) if a.len() == 4 => a[1].as_u64(),
            _ => None,
        }
        .ok_or_else(|| team_err("bad stored box"))?;
        out.insert(uid.clone(), seqno);
    }
    Ok(out)
}

/// Are the boxes of a recorded post still sealed to each recipient's current verified PUK?
/// `users` holds fresh, Merkle-anchored loads; `uvs` the user versions the post concerns (team
/// members and the change's own). A recipient without a matching load, user version or PUK
/// means no.
pub fn stored_boxes_current(
    stored: &BTreeMap<String, u64>,
    users: &HashMap<String, User>,
    uvs: &BTreeSet<String>,
) -> bool {
    stored.iter().all(|(uid, seqno)| {
        let Some(u) = users.get(uid) else {
            return false;
        };
        let Some(uv) = uvs
            .iter()
            .find(|uv| uv.split('%').next() == Some(uid.as_str()))
        else {
            return false;
        };
        box_recipient(u, uv).is_ok_and(|p| p.seqno == *seqno)
    })
}

/// Post a (possibly earlier recorded) `sig/multi` body. A rejection
/// ([`crate::provision::is_rejection`]) means nothing was done; any other error is ambiguous.
pub async fn repost(api: &Api, payload: &Json) -> Result<()> {
    api.post_json("sig/multi", payload, Auth::Required, &[SC_OK])
        .await
        .map(drop)
}

/// A granted downgrade lease (`downgrade/team`): its id and the Merkle seqno links must reach.
async fn request_lease(api: &Api, team_id: &str, uids: &[String]) -> Result<(String, u64)> {
    let r = api
        .post_form(
            "downgrade/team",
            &[("team_id", team_id), ("member_uids", &uids.join(","))],
            Auth::Required,
            &[SC_OK],
        )
        .await?;
    let id = r["downgrade_lease_id"]
        .as_str()
        .ok_or_else(|| team_err("downgrade lease without an id"))?
        .to_string();
    let seqno = r["merkle_seqno"]
        .as_u64()
        .ok_or_else(|| team_err("downgrade lease without a Merkle seqno"))?;
    Ok((id, seqno))
}

async fn cancel_lease(api: &Api, id: &str) {
    let _ = api
        .post_form(
            "downgrade/cancel",
            &[("downgrade_lease_id", id)],
            Auth::Required,
            &[SC_OK],
        )
        .await;
}

/// A verified root at least as new as `min` (`FetchRootFromServerByMinSeqno`).
async fn root_at_least(api: &Api, merkle: &Merkle, min: u64) -> Result<Root> {
    for _ in 0..LEASE_ROOT_ATTEMPTS {
        merkle.expire();
        let r = merkle.root(api, ADMIN_FRESHNESS).await?;
        if r.seqno >= min {
            return Ok(r);
        }
        tokio::time::sleep(LEASE_ROOT_DELAY).await;
    }
    Err(Error::Merkle(format!(
        "no Merkle root at or after {min} yet"
    )))
}

/// Make membership change `c` to the freshly loaded team `t`: load every non-removal target
/// and box recipient fresh, take a downgrade lease if needed, build, post. The caller reloads
/// the team afterwards.
pub async fn change(
    api: &Api,
    merkle: &Merkle,
    s: &Signer<'_>,
    t: &Team,
    loader: &impl Loader,
    c: &Change,
) -> Result<Posted> {
    check_change(t, s.me, c)?;
    let removing = c.set.values().any(|r| *r == Role::None);
    // Role changes need a fresh incarnation check even though no keys are boxed for them.
    let mut uids: BTreeSet<String> = c
        .set
        .iter()
        .filter(|(_, r)| **r != Role::None)
        .map(|(uv, _)| uv.split('%').next().unwrap_or(uv).to_string())
        .collect();
    if removing {
        uids.extend(
            t.members
                .iter()
                .filter(|(uv, r)| **r >= Role::Bot && c.set.get(*uv) != Some(&Role::None))
                .map(|(uv, _)| uv.split('%').next().unwrap_or(uv).to_string()),
        );
        uids.extend(
            implicit_admin_uvs(t)
                .iter()
                .map(|uv| uv.split('%').next().unwrap_or(uv).to_string()),
        );
    }
    let load = async || -> Result<HashMap<String, User>> {
        merkle.expire();
        let loaded =
            futures_util::future::try_join_all(uids.iter().map(|u| loader.fresh_uid(u))).await?;
        let users = loaded.into_iter().map(|u| (u.uid.clone(), u)).collect();
        check_assigned_members(c, &users)?;
        Ok(users)
    };
    // An early load fails fast (unknown or reset users) before any lease is taken.
    let early = load().await?;
    let down = downgraded(t, c);
    let lease = if down.is_empty() {
        None
    } else {
        Some(request_lease(api, &t.id, &down).await?)
    };
    let r = async {
        let root = match &lease {
            Some((_, min)) => root_at_least(api, merkle, *min).await?,
            None => merkle.root(api, ADMIN_FRESHNESS).await?,
        };
        // Recipients may have changed keys while we waited for the lease and root: load them
        // again right before boxing, and stop if anything moved (Go's `ChangeMembership`
        // reloads and retries; the caller can simply try again).
        let users = load().await?;
        if users
            .iter()
            .any(|(uid, u)| early.get(uid).map(|e| &e.link_ids) != Some(&u.link_ids))
        {
            return Err(team_err(
                "a member's keys changed while the change was prepared; try again",
            ));
        }
        let p = Prepared {
            users: &users,
            lease: lease.as_ref().map(|(id, _)| id.as_str()),
        };
        let built = build_change(s, t, &root, now(), c, &p)?;
        post_link(api, loader, &t.id, built, Intent::of(c)).await
    }
    .await;
    if let Some((id, _)) = &lease {
        cancel_lease(api, id).await;
    }
    r
}

/// Rotate the key of the freshly loaded team `t` (see [`build_rotate`]): every recipient is
/// loaded fresh (Merkle-anchored, pinned, current incarnation) right before boxing.
pub async fn rotate(
    api: &Api,
    merkle: &Merkle,
    s: &Signer<'_>,
    t: &Team,
    loader: &impl Loader,
) -> Result<Posted> {
    let uids: BTreeSet<String> = t
        .members
        .iter()
        .filter(|(_, r)| **r >= Role::Bot)
        .map(|(uv, _)| uv.split('%').next().unwrap_or(uv).to_string())
        .chain(
            implicit_admin_uvs(t)
                .iter()
                .map(|uv| uv.split('%').next().unwrap_or(uv).to_string()),
        )
        .collect();
    merkle.expire();
    let loaded =
        futures_util::future::try_join_all(uids.iter().map(|u| loader.fresh_uid(u))).await?;
    let users: HashMap<String, User> = loaded.into_iter().map(|u| (u.uid.clone(), u)).collect();
    let root = merkle.root(api, ADMIN_FRESHNESS).await?;
    let p = Prepared {
        users: &users,
        lease: None,
    };
    let built = build_rotate(s, t, &root, now(), &p)?;
    post_link(api, loader, &t.id, built, Intent::Rotate).await
}

/// Post a `team.leave` for us (after the caller demoted us to writer if we were an admin).
pub async fn leave(
    api: &Api,
    merkle: &Merkle,
    s: &Signer<'_>,
    t: &Team,
    loader: &impl Loader,
) -> Result<Posted> {
    let my_uv = format!("{}%{}", s.me.uid, s.me.subchain_start);
    if t.role(&my_uv) == Role::None {
        return Err(team_err(format!("you are not a member of {}", t.name)));
    }
    if t.role(&my_uv) >= Role::Admin {
        return Err(team_err("admins must step down to writer before leaving"));
    }
    let root = merkle.root(api, ADMIN_FRESHNESS).await?;
    let built = build_leave(s, t, &root, now())?;
    post_link(api, loader, &t.id, built, Intent::Leave).await
}

/// The team's description (`team/get showcase_only`; server data, not on the chain).
pub async fn description(api: &Api, team_id: &str) -> Result<String> {
    let r = api
        .get_json(
            "team/get",
            &[("id", team_id), ("showcase_only", "1")],
            Auth::Required,
            &[SC_OK],
        )
        .await?;
    Ok(r["showcase"]["description"]
        .as_str()
        .unwrap_or("")
        .to_string())
}

/// Set (or clear, with an empty text) the team's description (`SetTeamShowcase`, admins).
pub async fn set_description(api: &Api, team_id: &str, text: &str) -> Result<()> {
    let text = text.trim();
    let args: Vec<(&str, &str)> = if text.is_empty() {
        vec![("tid", team_id), ("clear_description", "1")]
    } else {
        vec![("tid", team_id), ("description", text)]
    };
    api.post_form("team/team_showcase", &args, Auth::Required, &[SC_OK])
        .await
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Kid, PukKeys, b64_decode};
    use crate::puk::PukRing;
    use crate::team::verify_team;
    use crate::user::{KeyInfo, KeyStatus};

    struct Fixture {
        user: User,
        sig: SigningKey,
        dh: DhKey,
        puk: PukKeys,
    }

    fn key(kid: Kid, sibkey: bool) -> (Kid, KeyInfo) {
        let info = KeyInfo {
            kid: kid.clone(),
            sibkey,
            status: KeyStatus::Active,
            parent: None,
            delegated_ctime: 0,
            revoked_at: None,
        };
        (kid, info)
    }

    fn fixture(name: &str, n: u8) -> Fixture {
        let sig = SigningKey::from_seed(&[n; 32]);
        let dh = DhKey::from_secret(&[n + 1; 32]);
        let puk = PukKeys::from_seed(&[n + 2; 32]);
        let mut user = User {
            uid: crate::user::uid_from_username(name),
            username: name.into(),
            eldest: Some(sig.kid()),
            subchain_start: 1,
            ..Default::default()
        };
        user.keys = [key(sig.kid(), true), key(dh.kid(), false)].into();
        user.puks.insert(
            1,
            PukPublic {
                generation: 1,
                sig_kid: puk.sig.kid(),
                enc_kid: puk.dh.kid(),
                seqno: 3,
                signed_by: sig.kid(),
            },
        );
        Fixture { user, sig, dh, puk }
    }

    fn uv(f: &Fixture) -> String {
        format!("{}%1", f.user.uid)
    }

    fn root() -> Root {
        Root {
            seqno: 9_000_000,
            hash_meta: [1; 32],
            ctime: 1_800_000_000,
            root_hash: [2; 64],
            legacy_uid_root: None,
            skips: Default::default(),
            pvl_hash: None,
            proof_services_hash: None,
        }
    }

    /// A served chain plus the key box (with prevs) `team/get` would give `who`.
    struct Served {
        chain: Vec<Json>,
        /// generation -> (payload of the post that introduced/boxed it)
        posts: Vec<Json>,
    }

    impl Served {
        fn push(&mut self, payload: &Json, signer: &User) {
            let item = &payload["sigs"][0];
            self.chain.push(json!({
                "seqno": self.chain.len() + 1,
                "version": 2,
                "sig": item["sig"],
                "payload_json": item["sig_inner"],
                "uid": signer.uid,
            }));
            self.posts.push(payload.clone());
        }

        /// The raw reply for `who`: the newest box for them and every prev.
        fn raw(&self, id: &str, who: &Fixture) -> Json {
            let mut b = Json::Null;
            let mut prevs = serde_json::Map::new();
            let mut masks = vec![];
            for p in &self.posts {
                let ptk = &p["per_team_key"];
                if ptk.is_null() {
                    continue;
                }
                let g = ptk["generation"].as_u64().unwrap();
                if let Some(bx) = ptk["boxes"][&who.user.uid].as_str() {
                    let v = msgpack::decode(&b64_decode(bx).unwrap()).unwrap();
                    let a = v.as_array().unwrap();
                    let mut nonce = b64_decode(ptk["nonce"].as_str().unwrap()).unwrap();
                    nonce.extend((a[2].as_u64().unwrap() as u32).to_be_bytes());
                    b = json!({
                        "generation": g,
                        "per_user_key_seqno": a[1].as_u64(),
                        "sender_kid": ptk["encrypting_kid"],
                        "nonce": b64_encode(&nonce),
                        "ctext": b64_encode(&msgpack::as_bytes(&a[3]).unwrap()),
                    });
                }
                if let Some(prev) = ptk["prev"].as_str() {
                    prevs.insert(g.to_string(), Json::from(prev));
                }
                masks
                    .push(json!({"application": 2, "generation": g, "mask": b64_encode(&[0; 32])}));
            }
            json!({"id": id, "chain": self.chain, "box": b, "prevs": prevs, "reader_key_masks": masks})
        }
    }

    fn users(fs: &[&Fixture]) -> HashMap<String, User> {
        fs.iter()
            .map(|f| (f.user.uid.clone(), f.user.clone()))
            .collect()
    }

    fn signer(f: &Fixture) -> Signer<'_> {
        Signer {
            me: &f.user,
            sig: &f.sig,
            dh: &f.dh,
        }
    }

    fn load(served: &Served, id: &str, who: &Fixture, all: &[&Fixture]) -> Team {
        let raw = served.raw(id, who);
        let mut t = verify_team(&raw, id, false, &users(all)).unwrap();
        let ring = PukRing {
            keys: [(1, who.puk.clone())].into(),
        };
        if t.members.contains_key(&uv(who)) {
            t.open_keys(&raw, &who.user, &ring).unwrap();
        }
        t
    }

    /// Some early team links leave the outer seq_type unset: Go accepts them
    /// (`AssertInnerOuterMatch`). A set outer type must still be the chain's own.
    #[test]
    fn early_links_without_an_outer_seq_type() {
        let a = fixture("alice", 10);
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let inner = payload["sigs"][0]["sig_inner"].as_str().unwrap();
        let load = |outer_seqtype: i64, inner: &str| {
            let outer = msgpack::encode(&Value::Array(vec![
                2.into(),
                1.into(),
                Value::Nil,
                msgpack::bin(sha256(inner.as_bytes()).to_vec()),
                LINK_TYPE_TEAM_ROOT.into(),
                outer_seqtype.into(),
                false.into(),
            ]));
            let mut served = Served { chain: vec![], posts: vec![payload.clone()] };
            served.chain.push(json!({
                "seqno": 1,
                "version": 2,
                "sig": a.sig.sign_info_v0(&outer).to_armored(),
                "payload_json": inner,
                "uid": a.user.uid,
            }));
            verify_team(&served.raw(&id, &a), &id, false, &users(&[&a]))
        };
        assert!(inner.contains("\"seq_type\":3"));
        assert!(load(SEQTYPE_SEMIPRIVATE, inner).is_ok());
        let t = load(0, inner).unwrap();
        assert_eq!(t.role(&uv(&a)), Role::Owner);
        // A set outer type of another chain, or a mismatched inner one, is refused.
        let err = |r: Result<Team>| r.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(err(load(1, inner)).contains("outer seqtype 1"));
        let public = inner.replace("\"seq_type\":3", "\"seq_type\":1");
        assert!(err(load(SEQTYPE_SEMIPRIVATE, &public)).contains("disagree"));
        // Unset outside, the inner one must still be the chain's (Go compares it with where
        // signers got their roles).
        for other in ["\"seq_type\":\"3\"", "\"seq_type\":1", "\"seq_type\":0", "\"seq_type\":null"] {
            let changed = inner.replace("\"seq_type\":3", other);
            assert!(err(load(0, &changed)).contains("disagree"), "{other}");
        }
        let missing = inner.replace("\"seq_type\":3,", "");
        assert!(!missing.contains("seq_type"));
        assert!(err(load(0, &missing)).contains("disagree"));
    }

    #[test]
    fn team_names() {
        assert_eq!(check_team_name("RkbT_1").unwrap(), "rkbt_1");
        for bad in ["a", "_ab", "a__b", "a.b", "abc-d", "a234567890123456x"] {
            assert!(check_team_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn create_add_change_role_remove_rotates_and_verifies() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let c = fixture("carol", 30);
        let all = [&a, &b, &c];
        let (id, payload) = build_root_team(&signer(&a), &root(), "Acme", 1_800_000_100).unwrap();
        assert_eq!(id, root_team_id("acme", false));
        let inner = payload["sigs"][0]["sig_inner"].as_str().unwrap();
        assert!(
            !inner.contains("is_implicit") && !inner.contains("invites"),
            "{inner}"
        );
        let mut served = Served {
            chain: vec![],
            posts: vec![],
        };
        served.push(&payload, &a.user);
        let t = load(&served, &id, &a, &all);
        assert_eq!(t.name, "acme");
        assert_eq!(t.role(&uv(&a)), Role::Owner);

        // Add bob (writer) and carol (reader): boxes of generation 1, no rotation.
        let change = Change {
            set: [(uv(&b), Role::Writer), (uv(&c), Role::Reader)].into(),
        };
        let p = Prepared {
            users: &users(&all),
            lease: None,
        };
        let post = build_change(&signer(&a), &t, &root(), 1_800_000_200, &change, &p)
            .unwrap()
            .payload;
        assert!(post["per_team_key"]["prev"].is_null());
        assert_eq!(post["per_team_key"]["boxes"].as_object().unwrap().len(), 2);
        served.push(&post, &a.user);
        let t = load(&served, &id, &b, &all);
        assert_eq!(t.role(&uv(&b)), Role::Writer);
        assert_eq!(t.latest_generation(), 1);
        assert!(t.chat_key(1).is_ok());

        // Promote bob to admin: no boxes at all.
        let t = load(&served, &id, &a, &all);
        let change = Change {
            set: [(uv(&b), Role::Admin)].into(),
        };
        let post = build_change(&signer(&a), &t, &root(), 1_800_000_300, &change, &p)
            .unwrap()
            .payload;
        assert!(post.get("per_team_key").is_none());
        assert!(downgraded(&t, &change).is_empty());
        served.push(&post, &a.user);

        // Bob (admin) removes carol: generation 2, boxed for alice and bob only.
        let t = load(&served, &id, &b, &all);
        let change = Change {
            set: [(uv(&c), Role::None)].into(),
        };
        assert_eq!(downgraded(&t, &change), vec![c.user.uid.clone()]);
        let p = Prepared {
            users: &users(&all),
            lease: Some("lease"),
        };
        let post = build_change(&signer(&b), &t, &root(), 1_800_000_400, &change, &p)
            .unwrap()
            .payload;
        let ptk = &post["per_team_key"];
        assert_eq!(ptk["generation"], 2);
        assert!(ptk["prev"].is_string());
        let boxed: BTreeSet<&String> = ptk["boxes"].as_object().unwrap().keys().collect();
        assert_eq!(boxed, BTreeSet::from([&a.user.uid, &b.user.uid]));
        assert_eq!(post["downgrade_lease_id"], "lease");
        served.push(&post, &b.user);
        for who in [&a, &b] {
            let t = load(&served, &id, who, &all);
            assert_eq!(t.latest_generation(), 2);
            assert!(t.chat_key(1).is_ok() && t.chat_key(2).is_ok());
            assert_eq!(t.role(&uv(&c)), Role::None);
        }
        // Carol gets no box of the new generation.
        assert!(served.raw(&id, &c)["box"]["generation"] == 1);

        // Bob may not remove the owner; nobody may remove the last owner.
        let t = load(&served, &id, &b, &all);
        let change = Change {
            set: [(uv(&a), Role::None)].into(),
        };
        assert!(build_change(&signer(&b), &t, &root(), 1, &change, &p).is_err());
        let t = load(&served, &id, &a, &all);
        let change = Change {
            set: [(uv(&a), Role::Writer)].into(),
        };
        assert!(check_change(&t, &a.user, &change).is_err());
    }

    #[test]
    fn recipients_must_be_current_incarnations() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let mut served = Served {
            chain: vec![],
            posts: vec![],
        };
        served.push(&payload, &a.user);
        let t = load(&served, &id, &a, &[&a, &b]);
        let mut reset = b.user.clone();
        reset.subchain_start = 5;
        let users = HashMap::from([
            (a.user.uid.clone(), a.user.clone()),
            (b.user.uid.clone(), reset),
        ]);
        let change = Change {
            set: [(uv(&b), Role::Writer)].into(),
        };
        let p = Prepared {
            users: &users,
            lease: None,
        };
        assert!(build_change(&signer(&a), &t, &root(), 1, &change, &p).is_err());
    }

    #[test]
    fn role_changes_require_the_current_incarnation_but_removals_do_not() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let all = [&a, &b];
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let mut served = Served { chain: vec![], posts: vec![] };
        served.push(&payload, &a.user);
        let t = load(&served, &id, &a, &all);
        let current = users(&all);
        let add = Change { set: [(uv(&b), Role::Writer)].into() };
        let p = Prepared { users: &current, lease: None };
        served.push(&build_change(&signer(&a), &t, &root(), 2, &add, &p).unwrap().payload, &a.user);
        let t = load(&served, &id, &a, &all);
        let promote = Change { set: [(uv(&b), Role::Admin)].into() };

        // A role-only assignment still needs Bob's verified current user version, but
        // needs no PUK because no key box is being made.
        let mut loaded = current.clone();
        loaded.get_mut(&b.user.uid).unwrap().puks.clear();
        let p = Prepared { users: &loaded, lease: None };
        let post = build_change(&signer(&a), &t, &root(), 3, &promote, &p).unwrap().payload;
        assert!(post.get("per_team_key").is_none());
        loaded.remove(&b.user.uid);
        let p = Prepared { users: &loaded, lease: None };
        assert!(build_change(&signer(&a), &t, &root(), 3, &promote, &p).is_err());

        // Bob's old membership remains on the team chain after an account reset.
        // Neither a new incarnation nor a reset with no new keys may be promoted.
        let mut reset = b.user.clone();
        reset.subchain_start = 5;
        loaded.insert(b.user.uid.clone(), reset);
        let p = Prepared { users: &loaded, lease: None };
        assert!(build_change(&signer(&a), &t, &root(), 3, &promote, &p).is_err());
        loaded.get_mut(&b.user.uid).unwrap().subchain_start = b.user.subchain_start;
        loaded.get_mut(&b.user.uid).unwrap().eldest = None;
        let p = Prepared { users: &loaded, lease: None };
        assert!(build_change(&signer(&a), &t, &root(), 3, &promote, &p).is_err());

        // Removing the obsolete membership still rotates for the remaining members.
        let remove = Change { set: [(uv(&b), Role::None)].into() };
        let p = Prepared { users: &loaded, lease: Some("lease") };
        let post = build_change(&signer(&a), &t, &root(), 3, &remove, &p).unwrap().payload;
        let boxes = post["per_team_key"]["boxes"].as_object().unwrap();
        assert_eq!(boxes.len(), 1);
        assert!(boxes.contains_key(&a.user.uid));
        served.push(&post, &a.user);
        let removed = load(&served, &id, &a, &all);
        assert_eq!(removed.role(&uv(&b)), Role::None);
    }

    #[test]
    fn leave_link_verifies() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let all = [&a, &b];
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let mut served = Served {
            chain: vec![],
            posts: vec![],
        };
        served.push(&payload, &a.user);
        let t = load(&served, &id, &a, &all);
        let change = Change {
            set: [(uv(&b), Role::Writer)].into(),
        };
        let p = Prepared {
            users: &users(&all),
            lease: None,
        };
        served.push(
            &build_change(&signer(&a), &t, &root(), 2, &change, &p)
                .unwrap()
                .payload,
            &a.user,
        );
        let t = load(&served, &id, &b, &all);
        let post = build_leave(&signer(&b), &t, &root(), 3).unwrap().payload;
        assert!(post["sigs"][0].get("public_keys").is_none());
        served.push(&post, &b.user);
        let t = load(&served, &id, &a, &all);
        assert_eq!(t.role(&uv(&b)), Role::None);
        assert_eq!(t.members.len(), 1);
    }

    #[test]
    fn rotations_by_writers_verify() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let c = fixture("carol", 30);
        let all = [&a, &b, &c];
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let mut served = Served {
            chain: vec![],
            posts: vec![],
        };
        served.push(&payload, &a.user);
        let t = load(&served, &id, &a, &all);
        let change = Change {
            set: [(uv(&b), Role::Writer), (uv(&c), Role::Reader)].into(),
        };
        let p = Prepared {
            users: &users(&all),
            lease: None,
        };
        served.push(
            &build_change(&signer(&a), &t, &root(), 2, &change, &p)
                .unwrap()
                .payload,
            &a.user,
        );
        // A reader may not rotate; a writer may (no admin section), boxed for everyone.
        let t = load(&served, &id, &c, &all);
        assert!(build_rotate(&signer(&c), &t, &root(), 3, &p).is_err());
        let t = load(&served, &id, &b, &all);
        let post = build_rotate(&signer(&b), &t, &root(), 3, &p).unwrap().payload;
        let inner = post["sigs"][0]["sig_inner"].as_str().unwrap();
        assert!(inner.contains("team.rotate_key") && !inner.contains("\"admin\""), "{inner}");
        assert!(post["sigs"][0]["public_keys"].is_object());
        let boxed: BTreeSet<&String> = post["per_team_key"]["boxes"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(boxed.len(), 3);
        served.push(&post, &b.user);
        for who in all {
            let t = load(&served, &id, who, &all);
            assert_eq!(t.latest_generation(), 2);
            assert!(t.chat_key(1).is_ok() && t.chat_key(2).is_ok());
        }
        // The owner's rotation names their admin location.
        let t = load(&served, &id, &a, &all);
        let post = build_rotate(&signer(&a), &t, &root(), 4, &p).unwrap().payload;
        assert!(post["sigs"][0]["sig_inner"].as_str().unwrap().contains("\"admin\""));
        served.push(&post, &a.user);
        assert_eq!(load(&served, &id, &c, &all).latest_generation(), 3);
    }

    #[test]
    fn ratchets_unblind_like_the_loader() {
        let mut t = Team::default();
        assert!(make_ratchet(&t).is_none());
        t.hidden_links = vec![[7; 32], [8; 32]];
        let (r, keys) = make_ratchet(&t).unwrap();
        let m = crate::team::parse_blinding_keys(&Json::from(keys)).unwrap();
        let r: [u8; 32] = hex::decode(r).unwrap().try_into().unwrap();
        assert_eq!(m.get(&r), Some(&(2, [8; 32])));
    }

    #[test]
    fn bots_and_admin_grants_with_subteams_are_refused() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let mut served = Served {
            chain: vec![],
            posts: vec![],
        };
        served.push(&payload, &a.user);
        let mut t = load(&served, &id, &a, &[&a, &b]);
        let set = |r: Role| Change {
            set: [(uv(&b), r)].into(),
        };
        assert!(check_change(&t, &a.user, &set(Role::Admin)).is_ok());
        // A restricted bot holds no key box: promoting it is refused, not left keyless.
        t.members.insert(uv(&b), Role::RestrictedBot);
        assert!(check_change(&t, &a.user, &set(Role::Writer)).is_err());
        t.members.remove(&uv(&b));
        // With subteams, new admins/owners would need subteam boxes.
        t.has_subteams = true;
        assert!(check_change(&t, &a.user, &set(Role::Admin)).is_err());
        assert!(check_change(&t, &a.user, &set(Role::Owner)).is_err());
        assert!(check_change(&t, &a.user, &set(Role::Writer)).is_ok());
    }

    /// In a subteam, an admin of the parent acts as an implicit admin (its `admin` location is
    /// in the parent), and nobody can be made an owner.
    #[test]
    fn subteam_changes_by_implicit_admins() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let mut served = Served {
            chain: vec![],
            posts: vec![],
        };
        served.push(&payload, &a.user);
        let parent = std::sync::Arc::new(load(&served, &id, &a, &[&a, &b]));
        let mut sub = Team::default();
        sub.id = format!("{}25", "ab".repeat(15));
        sub.parent_id = Some(parent.id.clone());
        sub.ancestors = vec![parent.clone()];
        assert_eq!(admin_location(&sub, &uv(&a)), Some((parent.id.clone(), 1)));
        assert_eq!(implicit_admin_uvs(&sub), vec![uv(&a)]);
        let set = |r: Role| Change {
            set: [(uv(&b), r)].into(),
        };
        assert!(check_change(&sub, &a.user, &set(Role::Writer)).is_ok());
        assert!(check_change(&sub, &a.user, &set(Role::Owner)).is_err());
        // Not an admin of any ancestor.
        assert!(check_change(&sub, &b.user, &set(Role::Writer)).is_err());
    }

    #[test]
    fn built_links_name_their_seqno_and_id() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let mut served = Served {
            chain: vec![],
            posts: vec![],
        };
        served.push(&payload, &a.user);
        let t = load(&served, &id, &a, &[&a, &b]);
        let users = users(&[&a, &b]);
        let p = Prepared {
            users: &users,
            lease: None,
        };
        let change = Change {
            set: [(uv(&b), Role::Writer)].into(),
        };
        let built = build_change(&signer(&a), &t, &root(), 1_800_000_200, &change, &p).unwrap();
        served.push(&built.payload, &a.user);
        let t2 = load(&served, &id, &a, &[&a, &b]);
        assert_eq!(built.link.seqno, 2);
        assert_eq!(t2.links[1], built.link.link_id);
    }

    #[test]
    fn stored_boxes_are_checked_against_current_puks() {
        let a = fixture("alice", 10);
        let b = fixture("bob", 20);
        let (id, payload) = build_root_team(&signer(&a), &root(), "acme", 1_800_000_100).unwrap();
        let mut served = Served {
            chain: vec![],
            posts: vec![],
        };
        served.push(&payload, &a.user);
        let t = load(&served, &id, &a, &[&a, &b]);
        let all = users(&[&a, &b]);
        let p = Prepared {
            users: &all,
            lease: None,
        };
        let change = Change {
            set: [(uv(&b), Role::Writer)].into(),
        };
        let built = build_change(&signer(&a), &t, &root(), 1_800_000_200, &change, &p).unwrap();
        let stored = stored_box_recipients(&built.payload).unwrap();
        assert_eq!(stored.keys().collect::<Vec<_>>(), vec![&b.user.uid]);
        let uvs: BTreeSet<String> = [uv(&a), uv(&b)].into();
        assert!(stored_boxes_current(&stored, &all, &uvs));
        // A newer PUK (or a reset, or a missing load) makes the stored boxes stale.
        let mut moved = stored.clone();
        *moved.get_mut(&b.user.uid).unwrap() += 1;
        assert!(!stored_boxes_current(&moved, &all, &uvs));
        let mut reset = all.clone();
        reset.get_mut(&b.user.uid).unwrap().subchain_start += 1;
        assert!(!stored_boxes_current(&stored, &reset, &uvs));
        let only_a = users(&[&a]);
        assert!(!stored_boxes_current(&stored, &only_a, &uvs));
        // No boxes (role change, leave): nothing to check.
        assert!(
            stored_box_recipients(&json!({"sigs": []}))
                .unwrap()
                .is_empty()
        );
    }
}
