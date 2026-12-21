//! Creating implicit teams (docs/protocol/teams.md §4.4; Go `teams/create.go`
//! `CreateImplicitTeam` + `makeSigAndPostRootTeam`).
//!
//! The `team.root` link is built exactly as Go builds it: the inner JSON (sorted keys, compact)
//! with the per-team-key reverse sig, the 7-element v2 outer link signed by our device key, and
//! the generation-1 seed boxed for every member's latest per-user key. Every recipient must be a
//! fresh, Merkle-anchored load that passes [`crate::user::box_recipient`]; users without a
//! per-user key are refused (Go would add a keybase-type invite instead; not supported).

use crate::api::{Api, Auth, SC_OK};
use crate::chat::{self, Conversation};
use crate::crypto::{DeviceKeys, DhKey, SigningKey, random_bytes};
use crate::error::{Error, Result};
use crate::merkle::{Merkle, Root};
use crate::puk::PukRing;
use crate::rpc::Rpc;
use crate::team::{IMPLICIT_PREFIX, SEQTYPE_SEMIPRIVATE, root_team_id};
use crate::team::{Team, load_implicit, normalize_display_name};
use crate::teamops;
use crate::user::{PukPublic, User, UserSource, box_recipient};
use serde_json::{Value as Json, json};
use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

/// `TeamMerkleFreshnessForAdmin`: the root in a team link is at most this old.
pub const ADMIN_FRESHNESS: Duration = Duration::from_secs(30);
/// `SCTeamReadError` from `team/implicit`: no such implicit team.
pub const SC_TEAM_READ_ERROR: i64 = 2623;
/// `SCTeamProvisionalCanKey` / `SCTeamProvisionalCannotKey`: some member is an unresolved
/// social assertion.
const SC_TEAM_PROVISIONAL: [i64; 2] = [2721, 2722];
/// Loads of a just-created team: it shows up in the Merkle tree within a few seconds.
const CREATED_LOAD_ATTEMPTS: usize = 8;
const CREATED_LOAD_DELAY: Duration = Duration::from_millis(1500);
/// `SCTeamImplicitDuplicate`: someone created the same implicit team concurrently.
pub const SC_TEAM_IMPLICIT_DUPLICATE: i64 = 2680;

fn team_err(m: impl std::fmt::Display) -> Error {
    Error::Team(m.to_string())
}

/// Who signs the link and sends the boxes: our verified user and the device keys we act as.
pub struct Signer<'a> {
    pub me: &'a User,
    pub sig: &'a SigningKey,
    pub dh: &'a DhKey,
}

/// A member to add as an owner (writer of the implicit team), with the per-user key their
/// seed box is for (from [`box_recipient`]).
pub struct Member {
    pub uv: String,
    pub puk: PukPublic,
}

/// A built `team.root` ready for `sig/multi`.
pub struct RootLink {
    pub team_id: String,
    /// `__keybase_implicit_team__<32 hex>`.
    pub name: String,
    /// The `sig/multi` JSON body.
    pub payload: Json,
}

/// Check the fresh loads of all members (we must be one) and pick their boxes' per-user keys.
pub fn members(me: &User, users: &[User]) -> Result<Vec<Member>> {
    let mut out: Vec<Member> = Vec::new();
    for u in users {
        let uv = format!("{}%{}", u.uid, u.subchain_start);
        let puk = box_recipient(u, &uv).map_err(|e| match e {
            Error::Chain(m) if u.latest_puk().is_none() => team_err(format!(
                "{} has no per-user key (an old account that has not used a recent client): \
                 starting a chat with them is not supported ({m})",
                u.username
            )),
            e => e,
        })?;
        if out
            .iter()
            .any(|m| m.uv.split('%').next() == Some(u.uid.as_str()))
        {
            return Err(team_err(format!("{} listed twice", u.username)));
        }
        out.push(Member {
            uv,
            puk: puk.clone(),
        });
    }
    if !users.iter().any(|u| u.uid == me.uid) {
        return Err(team_err("we must be a member of the new team"));
    }
    Ok(out)
}

/// Build the `team.root` link of a new private implicit team whose owners are `members` (Go's
/// `CreateImplicitTeam` with every member having a per-user key), signed at `ctime`.
pub fn build_root(s: &Signer, root: &Root, members: &[Member], ctime: i64) -> Result<RootLink> {
    let name = format!("{IMPLICIT_PREFIX}{}", hex::encode(random_bytes::<16>()));
    let team_id = root_team_id(&name, false);

    // Per-team key generation 1 (`NewTeamKeyManager`), boxed for every member's latest PUK.
    let key = teamops::NewKey::generate(1);
    let recipients: BTreeMap<String, PukPublic> = members
        .iter()
        .map(|m| {
            (
                m.uv.split('%').next().unwrap_or_default().to_string(),
                m.puk.clone(),
            )
        })
        .collect();
    let boxes = teamops::seal_boxes(s.dh, &key.seed, 1, &recipients, None)?;
    let owners: Vec<Json> = members.iter().map(|m| Json::from(m.uv.clone())).collect();
    let section = json!({
        "box_summary_hash": boxes.summary_hash,
        "id": team_id,
        "invites": {},
        "is_implicit": true,
        "members": {
            "admin": [],
            "bot": [],
            "owner": owners,
            "reader": [],
            "restricted_bot": [],
            "writer": [],
        },
        "name": name,
        "per_team_key": key.section(),
    });
    let link = teamops::link_json(s, root, ctime, "team.root", 1, None, section)?;
    let signed = teamops::sign_link(s, link, Some(&key.sig), teamops::LINK_TYPE_TEAM_ROOT)?;
    let payload = json!({
        "sigs": [{
            "sig": signed.sig,
            "signing_kid": s.sig.kid().to_hex(),
            "type": "team.root",
            "seq_type": SEQTYPE_SEMIPRIVATE,
            "sig_inner": signed.inner,
            "team_id": team_id,
            "public_keys": {
                "encryption": key.enc.kid().to_hex(),
                "signing": key.sig.kid().to_hex(),
            },
            "version": 2,
        }],
        "per_team_key": boxes.json,
    });
    Ok(RootLink {
        team_id,
        name,
        payload,
    })
}

/// Create a private implicit team with `users` (fresh Merkle-anchored loads, including our own)
/// as owners and post it. Returns the new team id. On [`SC_TEAM_IMPLICIT_DUPLICATE`] the caller
/// should look the team up again.
pub async fn create(api: &Api, merkle: &Merkle, s: &Signer<'_>, users: &[User]) -> Result<String> {
    let members = members(s.me, users)?;
    let root = merkle.root(api, ADMIN_FRESHNESS).await?;
    let ctime = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let link = build_root(s, &root, &members, ctime)?;
    api.post_json("sig/multi", &link.payload, Auth::Required, &[SC_OK])
        .await?;
    Ok(link.team_id)
}

// ---------------------------------------------------------------------------------------------
// Starting a conversation (Go `NewConversationLocal` for a 1:1 or group chat)

/// Where verified users come from: cached loads for verifying teams, and fresh loads for key
/// box recipients.
pub trait Directory: UserSource {
    /// A fresh (uncached) Merkle-anchored load of `username`, with whatever pins apply.
    fn fresh(&self, username: &str) -> impl Future<Output = Result<User>> + Send;
}

/// Fresh loads apply the eldest-key pins (by uid) after the fact.
impl Directory for crate::user::Direct<'_> {
    async fn fresh(&self, username: &str) -> Result<User> {
        let u = crate::user::load_user(
            self.api,
            self.merkle,
            crate::user::UserRef::Name(username),
            None,
        )
        .await?;
        check_eldest_pin(&u, self.pins.get(&u.uid).map(String::as_str))?;
        Ok(u)
    }
}

/// A freshly loaded user must still have the TOFU-pinned eldest key (hex), if one is pinned.
pub fn check_eldest_pin(u: &User, pin: Option<&str>) -> Result<()> {
    match pin {
        Some(p) if u.eldest.as_ref().map(|k| k.to_hex()).as_deref() != Some(p) => Err(
            Error::PinMismatch(format!("eldest key of {} changed", u.username)),
        ),
        _ => Ok(()),
    }
}

/// Everything about our session that starting a conversation needs.
pub struct Session<'a> {
    pub api: &'a Api,
    pub merkle: &'a Merkle,
    pub rpc: &'a Rpc,
    pub me: &'a User,
    pub puks: &'a PukRing,
    pub device_id: &'a str,
    /// The session's current signing identity: the provisioned device's keys, or the paper
    /// keys in paper-key-only mode.
    pub keys: &'a DeviceKeys,
}

/// The opened (or created) conversation and its verified team.
pub struct Opened {
    pub conv: Conversation,
    pub team: Team,
    pub created_team: bool,
    pub created_conv: bool,
}

/// Normalize the usernames of a new chat (`@` prefixes dropped, lowercase, deduplicated) and
/// add ours. Social assertions (`name@service`, phone numbers, e-mail) are not supported.
pub fn chat_members(me: &str, names: &[String]) -> Result<Vec<String>> {
    let mut out = vec![me.to_lowercase()];
    for n in names {
        let n = n.trim().trim_start_matches('@').to_lowercase();
        if n.is_empty() {
            continue;
        }
        if n.contains('@') || n.contains(':') || n.starts_with('+') {
            return Err(team_err(format!(
                "{n}: only Keybase users are supported, not social or contact assertions"
            )));
        }
        if n.len() > 16 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(team_err(format!("{n:?} is not a Keybase username")));
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out.sort();
    Ok(out)
}

fn status_code(e: &Error) -> Option<i64> {
    match e {
        Error::Api { status, .. } => Some(status.code),
        _ => None,
    }
}

/// Open the 1:1 or group chat with `names` (we are added): look up the implicit team and verify
/// it, else create it (every member loaded fresh and checked as a box recipient); then find its
/// chat conversation, else create that.
pub async fn open_or_create(
    s: &Session<'_>,
    dir: &impl Directory,
    names: &[String],
) -> Result<Opened> {
    let names = chat_members(&s.me.username, names)?;
    let display = normalize_display_name(&names.join(","))?;
    let me = Some((s.me, s.puks));
    let (team, created_team) = match load_implicit(s.api, s.merkle, &display, me, dir).await {
        Ok(t) => {
            // The name matches, but a member may have reset since: then the team holds their
            // old incarnation and new messages would go under keys they no longer have.
            let users = fresh_members(s, dir, &names).await?;
            check_current_members(&t, &users)?;
            (t, false)
        }
        Err(e) if status_code(&e) == Some(SC_TEAM_READ_ERROR) => {
            let users = fresh_members(s, dir, &names).await?;
            let signer = Signer {
                me: s.me,
                sig: &s.keys.sig,
                dh: &s.keys.dh,
            };
            match create(s.api, s.merkle, &signer, &users).await {
                Ok(_) => {}
                // Someone created it concurrently: use theirs.
                Err(e) if status_code(&e) == Some(SC_TEAM_IMPLICIT_DUPLICATE) => {}
                Err(e) => return Err(e),
            }
            let t = load_created(s, dir, &display).await?;
            check_current_members(&t, &users)?;
            (t, true)
        }
        Err(e) if status_code(&e).is_some_and(|c| SC_TEAM_PROVISIONAL.contains(&c)) => {
            return Err(team_err(format!(
                "{display} includes unresolved social assertions; not supported"
            )));
        }
        Err(e) => return Err(e),
    };

    let sender = chat::Sender {
        user: s.me,
        device_id: s.device_id,
        signer: &s.keys.sig,
        merkle: s.merkle,
    };
    let (conv, created_conv) = match existing_chat(s.rpc, &team).await? {
        Some(c) => (c, false),
        None => match chat::new_conversation(s.rpc, s.api, &team, &sender).await {
            Ok(id) => {
                let tlfid = hex::decode(&team.id).map_err(team_err)?;
                let conv = chat::get_inbox(s.rpc, std::slice::from_ref(&id))
                    .await?
                    .into_iter()
                    .find(|c| c.id == id && c.tlfid == tlfid && c.members_type == chat::MEMBERS_IMPTEAM
                        && c.visibility == chat::VISIBILITY_PRIVATE && c.topic_type == chat::TOPIC_CHAT
                        && current(c))
                    .ok_or_else(|| team_err("the new conversation is not in the inbox"))?;
                (conv, true)
            }
            Err(e) if status_code(&e) == Some(chat::SC_CHAT_CONV_EXISTS) => {
                let c = existing_chat(s.rpc, &team).await?
                    .ok_or_else(|| team_err("the conversation exists but cannot be found"))?;
                (c, false)
            }
            Err(e) => return Err(e),
        },
    };
    Ok(Opened {
        conv,
        team,
        created_team,
        created_conv,
    })
}

/// Resolve an existing canonical private chat without creating any remote state.
/// Participant lists alone cannot distinguish an implicit team's conflicted copies.
pub async fn lookup_existing(
    s: &Session<'_>, dir: &impl Directory, names: &[String],
) -> Result<Option<Opened>> {
    let names = chat_members(&s.me.username, names)?;
    let display = normalize_display_name(&names.join(","))?;
    let team = match load_implicit(s.api, s.merkle, &display, Some((s.me, s.puks)), dir).await {
        Ok(team) => team,
        Err(e) if status_code(&e) == Some(SC_TEAM_READ_ERROR) => return Ok(None),
        Err(e) => return Err(e),
    };
    check_current_members(&team, &fresh_members(s, dir, &names).await?)?;
    let Some(conv) = existing_chat(s.rpc, &team).await? else { return Ok(None) };
    Ok(Some(Opened { conv, team, created_team: false, created_conv: false }))
}

fn current(c: &Conversation) -> bool {
    matches!(c.member_status, 0 | 3 | 4) && c.finalized_by.is_none() && c.superseded_by.is_empty()
}

/// Upgrades keep the old TLF ID. Only use IDs signed into the verified canonical team.
/// Creation is safe only after all of these lookups have succeeded and returned no chats.
async fn existing_chat(rpc: &Rpc, team: &Team) -> Result<Option<Conversation>> {
    let native = std::iter::once((&team.id, chat::MEMBERS_IMPTEAM));
    let upgraded = team.kbfs_tlf_ids.iter().map(|id| (id, chat::MEMBERS_IMPTEAMUPGRADE));
    let mut found = None;
    let mut inactive = false;
    for (id, kind) in native.chain(upgraded) {
        let tlfid = hex::decode(id).map_err(team_err)?;
        for conv in chat::find_conversations(rpc, &tlfid).await? {
            if conv.members_type != kind {
                return Err(team_err("conversation type does not match the team's TLF"));
            }
            if !current(&conv) {
                inactive = true;
                continue;
            }
            if found.replace(conv).is_some() {
                return Err(team_err("multiple current conversations for this implicit team"));
            }
        }
    }
    if found.is_none() && inactive {
        return Err(team_err("no current conversation for this implicit team"));
    }
    Ok(found)
}

/// Fresh (uncached) loads of `names` against a fresh Merkle root (Go force-polls them).
async fn fresh_members(
    s: &Session<'_>,
    dir: &impl Directory,
    names: &[String],
) -> Result<Vec<User>> {
    s.merkle.expire();
    let users = futures_util::future::try_join_all(names.iter().map(|n| dir.fresh(n))).await?;
    if let Some((n, u)) = names
        .iter()
        .zip(&users)
        .find(|(n, u)| !u.username.eq_ignore_ascii_case(n))
    {
        return Err(team_err(format!("asked for {n}, loaded {}", u.username)));
    }
    Ok(users)
}

/// Every user (a fresh load) must be an owner of the implicit team in their current
/// incarnation (`uid%eldest_seqno`). Fails closed otherwise: re-adding a reset user (a
/// `change_membership` with key rotation) is not supported.
pub fn check_current_members(t: &Team, users: &[User]) -> Result<()> {
    for u in users {
        if u.eldest.is_none() {
            return Err(team_err(format!(
                "{} reset their account and has not set it up again",
                u.username
            )));
        }
        let uv = format!("{}%{}", u.uid, u.subchain_start);
        if t.members.get(&uv) != Some(&crate::team::Role::Owner) {
            return Err(team_err(format!(
                "{} reset their account since this chat was created; they must be re-added \
                 to it (not supported yet)",
                u.username
            )));
        }
    }
    Ok(())
}

/// Load a team we just created (or someone created concurrently); it needs a moment to appear
/// in the Merkle tree.
async fn load_created(s: &Session<'_>, dir: &impl Directory, display: &str) -> Result<Team> {
    let mut attempt = 0;
    loop {
        match load_implicit(s.api, s.merkle, display, Some((s.me, s.puks)), dir).await {
            Ok(t) => return Ok(t),
            Err(Error::Merkle(_) | Error::Api { .. }) if attempt + 1 < CREATED_LOAD_ATTEMPTS => {
                attempt += 1;
                tokio::time::sleep(CREATED_LOAD_DELAY).await;
                s.merkle.expire();
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Kid, PukKeys, b64_decode, b64_encode, sha256};
    use crate::msgpack;
    use crate::puk::PukRing;
    use crate::team::verify_team;
    use crate::user::{KeyInfo, KeyStatus};
    use std::collections::HashMap;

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

    fn fixture(name: &str, n: u8, with_puk: bool) -> Fixture {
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
        if with_puk {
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
        }
        Fixture { user, sig, dh, puk }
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

    /// The reply `team/get` would give `who` for the posted link.
    fn served(link: &RootLink, who: &Fixture, signer: &User) -> Json {
        let item = &link.payload["sigs"][0];
        let ptk = &link.payload["per_team_key"];
        let b = b64_decode(ptk["boxes"][&who.user.uid].as_str().unwrap()).unwrap();
        let b = msgpack::decode(&b).unwrap();
        let b = b.as_array().unwrap();
        let mut nonce = b64_decode(ptk["nonce"].as_str().unwrap()).unwrap();
        nonce.extend((b[2].as_u64().unwrap() as u32).to_be_bytes());
        json!({
            "id": link.team_id,
            "chain": [{
                "seqno": 1,
                "version": 2,
                "sig": item["sig"],
                "payload_json": item["sig_inner"],
                "uid": signer.uid,
            }],
            "box": {
                "generation": 1,
                "per_user_key_seqno": b[1].as_u64(),
                "sender_kid": ptk["encrypting_kid"],
                "nonce": b64_encode(&nonce),
                "ctext": b64_encode(&msgpack::as_bytes(&b[3]).unwrap()),
            },
            "reader_key_masks": [{"application": 2, "generation": 1, "mask": b64_encode(&[0; 32])}],
        })
    }

    #[test]
    fn root_link_verifies_and_opens_for_every_member() {
        let a = fixture("alice", 10, true);
        let b = fixture("bob", 20, true);
        let s = Signer {
            me: &a.user,
            sig: &a.sig,
            dh: &a.dh,
        };
        let ms = members(&a.user, &[a.user.clone(), b.user.clone()]).unwrap();
        let link = build_root(&s, &root(), &ms, 1_800_000_100).unwrap();
        assert!(link.name.starts_with(IMPLICIT_PREFIX) && link.name.len() == 25 + 32);

        // Go's JSON: sorted keys, compact, the outer link hashes exactly these bytes.
        let inner = link.payload["sigs"][0]["sig_inner"].as_str().unwrap();
        assert!(
            inner.starts_with(r#"{"body":{"key":{"eldest_kid":""#),
            "{inner}"
        );
        assert!(inner.contains(
            r#""expire_in":504576000,"prev":null,"seq_type":3,"seqno":1,"tag":"signature"}"#
        ));
        assert!(inner.contains(&format!(r#""hash":"{}""#, "02".repeat(64))));

        let users: HashMap<String, User> = [&a, &b]
            .iter()
            .map(|f| (f.user.uid.clone(), f.user.clone()))
            .collect();
        for who in [&a, &b] {
            let raw = served(&link, who, &a.user);
            let mut t = verify_team(&raw, &link.team_id, false, &users).unwrap();
            assert!(t.implicit && !t.public);
            assert_eq!(t.implicit_display_name().unwrap(), "alice,bob");
            let ring = PukRing {
                keys: [(1, who.puk.clone())].into(),
            };
            t.open_keys(&raw, &who.user, &ring).unwrap();
            assert_eq!(t.latest_generation(), 1);
            t.chat_key(1).unwrap();
        }

        // The box summary is the canonical {uid: puk seqno} map, hashed into the link.
        let summary = b64_decode(
            link.payload["per_team_key"]["public_summary"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let link_json: Json = serde_json::from_str(inner).unwrap();
        assert_eq!(
            link_json["body"]["team"]["box_summary_hash"],
            hex::encode(sha256(&summary))
        );
        let m = msgpack::decode(&summary).unwrap();
        assert_eq!(m.as_map().unwrap().len(), 2);
    }

    #[test]
    fn tampered_links_are_rejected_by_our_own_verifier() {
        let a = fixture("alice", 10, true);
        let s = Signer {
            me: &a.user,
            sig: &a.sig,
            dh: &a.dh,
        };
        let ms = members(&a.user, std::slice::from_ref(&a.user)).unwrap();
        let link = build_root(&s, &root(), &ms, 1_800_000_100).unwrap();
        let users = HashMap::from([(a.user.uid.clone(), a.user.clone())]);
        let mut raw = served(&link, &a, &a.user);
        let inner = raw["chain"][0]["payload_json"]
            .as_str()
            .unwrap()
            .replace("alice", "alicf");
        raw["chain"][0]["payload_json"] = inner.into();
        assert!(verify_team(&raw, &link.team_id, false, &users).is_err());
    }

    #[test]
    fn reset_members_of_an_existing_team_are_refused() {
        let a = fixture("alice", 10, true);
        let b = fixture("bob", 20, true);
        let s = Signer {
            me: &a.user,
            sig: &a.sig,
            dh: &a.dh,
        };
        let ms = members(&a.user, &[a.user.clone(), b.user.clone()]).unwrap();
        let link = build_root(&s, &root(), &ms, 1_800_000_100).unwrap();
        let users: HashMap<String, User> = [&a, &b]
            .iter()
            .map(|f| (f.user.uid.clone(), f.user.clone()))
            .collect();
        let t = verify_team(&served(&link, &a, &a.user), &link.team_id, false, &users).unwrap();
        check_current_members(&t, &[a.user.clone(), b.user.clone()]).unwrap();
        // Bob reset and came back: a new eldest seqno, so a new user version.
        let mut again = b.user.clone();
        again.subchain_start = 7;
        let e = check_current_members(&t, &[a.user.clone(), again]).unwrap_err();
        assert!(e.to_string().contains("bob reset their account"), "{e}");
        let mut gone = b.user.clone();
        gone.eldest = None;
        assert!(check_current_members(&t, &[gone]).is_err());
    }

    #[test]
    fn recipients_need_a_per_user_key_and_include_us() {
        let a = fixture("alice", 10, true);
        let old = fixture("oldie", 30, false);
        let e = members(&a.user, &[a.user.clone(), old.user.clone()])
            .err()
            .unwrap();
        assert!(e.to_string().contains("oldie has no per-user key"), "{e}");
        let b = fixture("bob", 20, true);
        assert!(members(&a.user, std::slice::from_ref(&b.user)).is_err());
        // A reset since the load's user version is refused by box_recipient.
        let mut reset = b.user.clone();
        reset.eldest = None;
        assert!(members(&a.user, &[a.user.clone(), reset]).is_err());
    }

    fn inbox_row(tlf: &[u8], kind: i64, visibility: i64, member_status: i64) -> msgpack::Value {
        inbox_row_with_status(tlf, kind, visibility, member_status, 0)
    }

    fn inbox_row_with_status(
        tlf: &[u8], kind: i64, visibility: i64, member_status: i64, status: i64,
    ) -> msgpack::Value {
        use msgpack::{bin, map};
        let topic = vec![member_status as u8; 16];
        let id = sha256(&[tlf, &topic, b"1"].concat());
        let triple = map([
            ("tlfid", bin(tlf)), ("topicType", chat::TOPIC_CHAT.into()), ("topicID", bin(topic)),
        ]);
        let md = map([
            ("conversationID", bin(id)), ("idTriple", triple),
            ("membersType", kind.into()), ("visibility", visibility.into()),
            ("status", status.into()),
        ]);
        map([("metadata", md), ("readerInfo", map([("status", member_status.into())]))])
    }

    async fn inbox_reply(
        server: &mut tokio::io::DuplexStream, tlf: &[u8], kind: i64, rows: Vec<msgpack::Value>,
    ) {
        use crate::chat::tests::{action_request, action_response};
        use msgpack::{Value, get, map};
        let req = action_request(server).await;
        assert_eq!(req[2].as_str(), Some("chat.1.remote.getInboxRemote"));
        let query = get(&req[3].as_array().unwrap()[0], "query").unwrap();
        assert_eq!(get(query, "tlfID"), Some(&msgpack::bin(tlf)));
        assert_eq!(get(query, "tlfVisibility"), Some(&chat::VISIBILITY_PRIVATE.into()));
        assert!(get(query, "membersTypes").unwrap().as_array().unwrap().contains(&kind.into()));
        assert_eq!(get(query, "memberStatus"), Some(&Value::Array((0..=5).map(Value::from).collect())));
        // Model the remote default: without explicit conversation statuses, even an
        // active member's muted or hidden conversation is absent from the reply.
        let statuses = get(query, "status").and_then(Value::as_array).filter(|s| !s.is_empty())
            .cloned().unwrap_or_else(|| vec![0.into(), 1.into()]);
        let rows = rows.into_iter().filter(|row| {
            let md = get(row, "metadata").unwrap();
            statuses.contains(get(md, "status").unwrap())
        }).collect();
        let full = map([("conversations", Value::Array(rows))]);
        action_response(server, &req, map([("inbox", map([("full", full)]))])).await;
    }

    #[tokio::test]
    async fn canonical_chat_finds_muted_and_hidden_native_and_upgraded_chats() {
        use chat::{MEMBERS_IMPTEAM as NATIVE, MEMBERS_IMPTEAMUPGRADE as UPGRADE, VISIBILITY_PRIVATE as PRIVATE};
        let native = [1u8; 16];
        let old = [2u8; 16];
        for kind in [NATIVE, UPGRADE] {
            for status in [crate::channels::STATUS_IGNORED, crate::channels::STATUS_MUTED] {
                let team = Team::with_test_keys(&hex::encode(native), &[], &[], &[hex::encode(old)]);
                let tlf = if kind == NATIVE { native } else { old };
                let row = inbox_row_with_status(&tlf, kind, PRIVATE, 0, status);
                let (rpc, mut server) = Rpc::test_connection();
                let task = tokio::spawn(async move { existing_chat(&rpc, &team).await });
                let (native_rows, old_rows) = if kind == NATIVE { (vec![row], vec![]) } else { (vec![], vec![row]) };
                inbox_reply(&mut server, &native, NATIVE, native_rows).await;
                inbox_reply(&mut server, &old, UPGRADE, old_rows).await;
                let found = task.await.unwrap().unwrap().expect("reuse the existing canonical chat");
                assert_eq!(found.tlfid, tlf);
                assert_eq!(found.members_type, kind);
                assert_eq!(found.status, status);
                assert_eq!(found.member_status, 0);
            }
        }
    }

    #[tokio::test]
    async fn private_chat_queries_include_upgrades_and_check_the_returned_tlf() {
        use chat::{MEMBERS_IMPTEAMUPGRADE as UPGRADE, VISIBILITY_PRIVATE as PRIVATE};
        let (rpc, mut server) = Rpc::test_connection();
        let tlf = [2; 16];
        let task = tokio::spawn(async move { chat::find_conversations(&rpc, &tlf).await });
        inbox_reply(&mut server, &tlf, UPGRADE, vec![
            inbox_row(&tlf, UPGRADE, PRIVATE, 0),
            inbox_row(&[3; 16], UPGRADE, PRIVATE, 0),
            inbox_row(&tlf, UPGRADE, chat::VISIBILITY_PUBLIC, 0),
            inbox_row(&tlf, chat::MEMBERS_TEAM, PRIVATE, 0),
        ]).await;
        let rows = task.await.unwrap().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].tlfid, tlf);
        assert_eq!(rows[0].members_type, UPGRADE);
    }

    #[tokio::test]
    async fn canonical_chat_checks_the_signed_tlf_before_allowing_creation() {
        use chat::{MEMBERS_IMPTEAM as NATIVE, MEMBERS_IMPTEAMUPGRADE as UPGRADE, VISIBILITY_PRIVATE as PRIVATE};
        let native = [1u8; 16];
        let old = [2u8; 16];
        let lookup = |native_rows, old_rows| async move {
            let team = Team::with_test_keys(&hex::encode(native), &[], &[], &[hex::encode(old)]);
            let (rpc, mut server) = Rpc::test_connection();
            let task = tokio::spawn(async move { existing_chat(&rpc, &team).await });
            inbox_reply(&mut server, &native, NATIVE, native_rows).await;
            inbox_reply(&mut server, &old, UPGRADE, old_rows).await;
            task.await.unwrap()
        };
        let upgraded = inbox_row(&old, UPGRADE, PRIVATE, 0);
        let found = lookup(vec![], vec![upgraded.clone()]).await.unwrap().unwrap();
        assert_eq!(found.tlfid, old);
        assert_eq!(found.members_type, UPGRADE);
        assert!(lookup(vec![], vec![]).await.unwrap().is_none());
        // A second current chat is ambiguous. A stale or wrongly typed row alone
        // must not be used, or give permission to start another chat.
        assert!(lookup(vec![inbox_row(&native, NATIVE, PRIVATE, 0)], vec![upgraded]).await.is_err());
        assert!(lookup(vec![], vec![inbox_row(&old, UPGRADE, PRIVATE, 2)]).await.is_err());
        assert!(lookup(vec![], vec![inbox_row(&old, NATIVE, PRIVATE, 0)]).await.is_err());
    }
}
