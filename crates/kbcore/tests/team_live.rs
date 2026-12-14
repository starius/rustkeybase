//! Team chain verification against `team/get` replies recorded from the live test accounts:
//! the implicit team of A and B, and team rkbt249306 (owner B; A added as writer, removed with a
//! key rotation, re-added).
//! Key boxes and masks are stripped from the fixtures; key opening is covered by unit tests.

use kbcore::crypto::{Kid, NaclSigInfo, b64_encode};
use kbcore::team::{Role, Team, verify_team};
use kbcore::user::{User, verify_chain};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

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
