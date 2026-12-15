//! Team chain verification against `team/get` replies recorded from the live test accounts:
//! the implicit team of A and B, and team rkbt249306 (owner B; A added as writer, removed with a
//! key rotation, re-added).
//! Key boxes and masks are stripped from the fixtures; key opening is covered by unit tests.

use kbcore::crypto::{Kid, NaclSigInfo, b64_encode};
use kbcore::team::{Role, Team, verify_team, verify_team_in};
use kbcore::user::{User, verify_chain};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const A: &str = "87616a9b7d025881c505a97a8558f819";
const B: &str = "5620b02c0f303030303f7ffc7cfc0619";
const IMP: &str = "c572860f931a187ca3d7fe555b606e24";
const NAMED: &str = "f4f862a71aab7cf1e9cb3bc2f450bd24";

fn data(name: &str) -> Value {
    let p = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn users() -> HashMap<String, User> {
    ["a", "b"]
        .into_iter()
        .map(|who| {
            let them = data(&format!("live/lookup_{who}.json"))["them"].clone();
            let keys: HashSet<Kid> = them["public_keys"]["all_bundles"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| Kid::from_hex(k.as_str().unwrap()).unwrap())
                .collect();
            let sigs = data(&format!("live/sigs_{who}.json"));
            let u = verify_chain(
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

fn verify(raw: &Value, id: &str) -> kbcore::Result<Team> {
    verify_team(raw, id, false, &users())
}

#[test]
fn implicit_team() {
    let t = verify(&data("team/imp_team.json"), IMP).unwrap();
    assert!(t.implicit && !t.public);
    assert_eq!(t.role(&format!("{A}%1")), Role::Owner);
    assert_eq!(t.role(&format!("{B}%1")), Role::Owner);
    assert_eq!(t.latest_generation(), 1);
    assert_eq!(t.implicit_display_name().unwrap(), "rkba249306,rkbb249306");
    let tail = t.tail().unwrap();
    t.check_pins(Some(&hex::encode(t.genesis().unwrap())), Some(&tail), None)
        .unwrap();
    assert!(matches!(
        t.check_pins(Some(&"00".repeat(32)), None, None),
        Err(kbcore::Error::PinMismatch(_))
    ));
}

#[test]
fn named_team_with_writer() {
    let t = verify(&data("team/team_t.json"), NAMED).unwrap();
    assert_eq!(t.name, "rkbt249306");
    assert!(!t.implicit);
    assert_eq!(t.role(&format!("{B}%1")), Role::Owner);
    assert_eq!(t.role(&format!("{A}%1")), Role::Writer);
    // A was added (seqno 2), removed with a key rotation (3) and re-added (4).
    assert_eq!(t.role_at(&format!("{A}%1"), 1), Role::None);
    assert_eq!(t.role_at(&format!("{A}%1"), 3), Role::None);
    assert_eq!(t.links.len(), 4);
    assert_eq!(t.latest_generation(), 2);
    assert_eq!(t.ptks[&2].seqno, 3);
    // A pinned tail beyond what the server now shows is a rollback.
    let mut ahead = t.tail().unwrap();
    ahead.seqno += 1;
    assert!(t.check_pins(None, Some(&ahead), None).is_err());
}

/// A trailing stub is chained but not signed: it must not become the vouched-for tail.
#[test]
fn trailing_stub_is_not_a_verified_tail() {
    let mut raw = data("team/team_t.json");
    let full = verify(&raw, NAMED).unwrap();
    let last = full.links.last().unwrap();
    let mut outer = vec![0x97, 0x02, 0x05, 0xc4, 0x20];
    outer.extend_from_slice(last);
    outer.extend_from_slice(&[0xc4, 0x20]);
    outer.extend_from_slice(&[7; 32]);
    outer.extend_from_slice(&[47, 0x03, 0xc2]); // team.kbfs (may be stubbed), seqtype 3, ignore=false
    raw["chain"].as_array_mut().unwrap().push(serde_json::json!({
        "seqno": 5, "version": 2, "s2": b64_encode(&outer), "sig": "", "payload_json": "", "uid": "", "eldest_seqno": 1
    }));
    let t = verify(&raw, NAMED).unwrap();
    assert_eq!(t.links.len(), 5);
    assert_eq!(t.tail(), full.tail());
}

#[test]
fn tampering_is_rejected() {
    type Mutation = fn(&mut Value);
    let cases: [(&str, &str, Mutation); 9] = [
        ("wrong id", IMP, |r| r["id"] = NAMED.into()),
        ("dropped root", NAMED, |r| {
            r["chain"].as_array_mut().unwrap().remove(0);
        }),
        ("payload edited", NAMED, |r| {
            let p = r["chain"][1]["payload_json"]
                .as_str()
                .unwrap()
                .replace("\"writer\"", "\"admin\"");
            r["chain"][1]["payload_json"] = p.into();
        }),
        ("signer uid swapped", NAMED, |r| {
            r["chain"][1]["uid"] = A.into()
        }),
        ("stubbed root", IMP, |r| {
            let si = NaclSigInfo::from_armored(r["chain"][0]["sig"].as_str().unwrap()).unwrap();
            r["chain"][0]["s2"] = b64_encode(&si.payload).into();
            r["chain"][0]["payload_json"] = "".into();
            r["chain"][0]["sig"] = "".into();
        }),
        ("public flag", IMP, |r| {
            r["id"] = format!("{}2e", &IMP[..30]).into()
        }),
        ("hidden garbage", IMP, |r| {
            r["hidden"] = serde_json::json!([{"o": "kQ=="}])
        }),
        ("server seqno", NAMED, |r| r["chain"][1]["seqno"] = 3.into()),
        ("server version", NAMED, |r| {
            r["chain"][1]["version"] = 1.into()
        }),
    ];
    for (what, id, f) in cases {
        let mut raw = data(if id == IMP {
            "team/imp_team.json"
        } else {
            "team/team_t.json"
        });
        f(&mut raw);
        let id = raw["id"].as_str().unwrap().to_string();
        let id = if what == "wrong id" {
            IMP.to_string()
        } else {
            id
        };
        assert!(verify(&raw, &id).is_err(), "accepted: {what}");
    }
    // The writer link signed by a user whose chain we did not load.
    let mut u = users();
    u.remove(B);
    assert!(verify_team(&data("team/team_t.json"), NAMED, false, &u).is_err());
}

// Subteams (recorded 2026-12-15 as A): rkbsubt249306 (owner B, admin A, writer C) with
// subteams `member` (A writer, C reader, B admin; it has the subteam `member.deep`, A reader)
// and `implicit` (no members: A and B are implicit admins); rkbsubr249306.inner (A writer),
// whose parent A is not in (recorded as a subteam reader: `read_subteam_id`).
const SUB_PARENT: &str = "e9768fa927246a2025a48aca74dcd124";
const SUB_MEMBER: &str = "3ec24d66f34335e01b1d5b2055a5fe25";
const SUB_DEEP: &str = "ae895b97c7c8acc22e14c03461324825";
const SUB_IMPLICIT: &str = "45404ea1e0585a618430423c16af6725";
const SUB_INNER: &str = "5074eb0cf18e486a0eeda08c0f1fbb25";
const SUB_INNER_PARENT: &str = "6e0ade6c8d9c98ae1927f419aaaae924";

fn sub_tree() -> (Arc<Team>, Arc<Team>) {
    let parent = Arc::new(verify(&data("team/sub_parent.json"), SUB_PARENT).unwrap());
    let member = verify_team_in(
        &data("team/sub_member.json"),
        SUB_MEMBER,
        false,
        &users(),
        std::slice::from_ref(&parent),
    )
    .unwrap();
    (parent, Arc::new(member))
}

#[test]
fn subteams_verify_against_their_parents() {
    let (parent, member) = sub_tree();
    assert_eq!(parent.name, "rkbsubt249306");
    assert!(parent.has_subteams && !parent.is_subteam());
    assert_eq!(
        parent.subteams(),
        vec![
            (
                SUB_IMPLICIT.to_string(),
                "rkbsubt249306.implicit".to_string()
            ),
            (SUB_MEMBER.to_string(), "rkbsubt249306.member".to_string()),
        ]
    );
    assert_eq!(member.name, "rkbsubt249306.member");
    assert_eq!(member.parent_id.as_deref(), Some(SUB_PARENT));
    assert_eq!(member.role(&format!("{A}%1")), Role::Writer);
    assert_eq!(member.role(&format!("{B}%1")), Role::Admin);
    assert_eq!(member.latest_generation(), 2);
    // B (owner) and A (admin) of the parent are the implicit admins.
    let admins: HashSet<String> = member
        .implicit_admins()
        .into_iter()
        .map(|(uv, _, _)| uv)
        .collect();
    assert_eq!(admins, HashSet::from([format!("{A}%1"), format!("{B}%1")]));

    let deep = verify_team_in(
        &data("team/sub_deep.json"),
        SUB_DEEP,
        false,
        &users(),
        &[member.clone(), parent.clone()],
    )
    .unwrap();
    assert_eq!(deep.name, "rkbsubt249306.member.deep");
    assert_eq!(deep.role(&format!("{A}%1")), Role::Reader);

    // No explicit members: its key rotation is by an implicit admin (A, admin of the parent).
    let implicit = verify_team_in(
        &data("team/sub_implicit.json"),
        SUB_IMPLICIT,
        false,
        &users(),
        std::slice::from_ref(&parent),
    )
    .unwrap();
    assert!(implicit.members.is_empty());
    assert_eq!(implicit.latest_generation(), 2);

    // A parent we are not in, as a subteam reader sees it.
    let reader =
        Arc::new(verify(&data("team/sub_inner_parent_reader.json"), SUB_INNER_PARENT).unwrap());
    assert!(reader.subteam_reader);
    let inner = verify_team_in(
        &data("team/sub_inner.json"),
        SUB_INNER,
        false,
        &users(),
        &[reader],
    )
    .unwrap();
    assert_eq!(inner.name, "rkbsubr249306.inner");
}

#[test]
fn subteams_need_their_real_parent() {
    let (parent, member) = sub_tree();
    let raw = data("team/sub_member.json");
    // Without ancestors, or under another team.
    assert!(verify(&raw, SUB_MEMBER).is_err());
    let other = Arc::new(verify(&data("team/team_t.json"), NAMED).unwrap());
    assert!(verify_team_in(&raw, SUB_MEMBER, false, &users(), &[other]).is_err());
    // A parent chain that does not (yet) record the subteam.
    let mut early = data("team/sub_parent.json");
    early["chain"].as_array_mut().unwrap().truncate(3);
    let early = Arc::new(verify(&early, SUB_PARENT).unwrap());
    assert!(verify_team_in(&raw, SUB_MEMBER, false, &users(), &[early]).is_err());
    // The parent's record of another subteam does not do.
    assert!(
        verify_team_in(
            &data("team/sub_implicit.json"),
            SUB_IMPLICIT,
            false,
            &users(),
            std::slice::from_ref(&member),
        )
        .is_err()
    );
    // A subteam reader reply for a root team cannot hold hidden links.
    let mut r = data("team/sub_inner_parent_reader.json");
    r["hidden"] = serde_json::json!([{"o": "kQ=="}]);
    assert!(verify(&r, SUB_INNER_PARENT).is_err());
    let _ = parent;
}
