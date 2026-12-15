//! Merkle verification against replies recorded from the live server (tests/data/merkle/):
//! the root at seqno 27934490 with its skip sequence back to the checkpoint, and the paths of the
//! test users A and B, the team rkbt249306, the implicit team of A and B, and the legacy user
//! `max` (uid not derived from the name: proved through the username tree). Plus tampering.

use kbcore::merkle::{
    Root, RootPin, check_advance, check_user_reply, verify_path, verify_reset_chain,
    verify_skip_sequence,
};
use serde_json::{Value, json};

const A: &str = "87616a9b7d025881c505a97a8558f819";
const B: &str = "5620b02c0f303030303f7ffc7cfc0619";
const MAX: &str = "dbb165b7879fe7b1174df73bed0b9500";

fn data(name: &str) -> Value {
    let p = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn root() -> Root {
    Root::from_reply(&data("merkle/root.json")).unwrap()
}

fn skips(r: &Value) -> Vec<String> {
    serde_json::from_value(r["skips"].clone()).unwrap()
}

fn is_merkle_err<T: std::fmt::Debug>(r: kbcore::Result<T>) -> bool {
    matches!(r, Err(kbcore::Error::Merkle(_)))
}

// ---------------------------------------------------------------------------------------------
// Roots

#[test]
fn root_links_back_to_the_checkpoint() {
    let raw = data("merkle/root.json");
    let r = root();
    assert_eq!(r.seqno, 27934490);
    assert_eq!(skips(&raw).len(), 8);
    check_advance(&r, &skips(&raw), &RootPin::checkpoint()).unwrap();
    // The same root again needs no skips; an older one is a rollback.
    check_advance(&r, &[], &r.pin()).unwrap();
    let mut newer = r.pin();
    newer.seqno += 1;
    assert!(is_merkle_err(check_advance(&r, &[], &newer)));
    // Same seqno, different root: a fork.
    let mut fork = r.pin();
    fork.hash_meta = "00".repeat(32);
    assert!(is_merkle_err(check_advance(&r, &[], &fork)));
}

#[test]
fn root_tampering_is_rejected() {
    type Mutation = fn(&mut Value);
    let cases: [(&str, Mutation); 6] = [
        ("payload edited", |r| {
            let p = r["payload_json"]
                .as_str()
                .unwrap()
                .replace("\"seqno\":27934490", "\"seqno\":27934491");
            r["payload_json"] = p.into();
        }),
        ("payload whitespace", |r| {
            let p = format!("{} ", r["payload_json"].as_str().unwrap());
            r["payload_json"] = p.into();
        }),
        ("unpinned signer only", |r| {
            let sig = r["sigs"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap()
                .clone();
            r["sigs"] = json!({ "0120aaaa": sig });
        }),
        ("no signatures", |r| r["sigs"] = json!({})),
        ("signature byte flipped", |r| {
            let k = kbcore::merkle::MERKLE_KID;
            let s = r["sigs"][k]["sig"].as_str().unwrap().to_string();
            let mut b = kbcore::crypto::b64_decode(&s).unwrap();
            let n = b.len();
            b[n - 40] ^= 1;
            r["sigs"][k]["sig"] = kbcore::crypto::b64_encode(&b).into();
        }),
        ("reply seqno", |r| r["seqno"] = 27934491.into()),
    ];
    for (what, f) in cases {
        let mut raw = data("merkle/root.json");
        f(&mut raw);
        assert!(Root::from_reply(&raw).is_err(), "{what} accepted");
    }
}

#[test]
fn skip_sequence_tampering_is_rejected() {
    let raw = data("merkle/root.json");
    let r = root();
    let ck = RootPin::checkpoint();
    let good = skips(&raw);
    let mut dropped = good.clone();
    dropped.remove(3);
    assert!(verify_skip_sequence(&r, &dropped, &ck).is_err());
    let mut swapped = good.clone();
    swapped.swap(2, 3);
    assert!(verify_skip_sequence(&r, &swapped, &ck).is_err());
    let mut edited = good.clone();
    edited[4] = edited[4].replace("\"type\":\"merkle_root\"", "\"type\":\"merkle_root\" ");
    assert!(verify_skip_sequence(&r, &edited, &ck).is_err());
    // A different anchor at the checkpoint seqno (a fork before it) does not link up.
    let mut other = ck.clone();
    other.hash_meta = "11".repeat(32);
    assert!(verify_skip_sequence(&r, &good, &other).is_err());
    // From another anchor, the sequence has a different shape.
    let mut later = ck.clone();
    later.seqno += 1;
    assert!(verify_skip_sequence(&r, &good, &later).is_err());
}

// ---------------------------------------------------------------------------------------------
// Paths

#[test]
fn legacy_username_is_proved_through_the_uid_tree() {
    let raw = data("merkle/path_max.json");
    let leaf = check_user_reply(&root(), MAX, &raw).unwrap();
    assert_eq!(leaf.username, "max");
    let mut bad = raw.clone();
    bad["username"] = "maxx".into();
    bad["username_cased"] = "maxx".into();
    assert!(check_user_reply(&root(), MAX, &bad).is_err());
}

#[test]
fn path_tampering_is_rejected() {
    let raw = data("merkle/path_a.json");
    let r = root();
    let steps = raw["path"].as_array().unwrap().len();
    type Mutation = fn(&mut Value, usize);
    let cases: [(&str, Mutation); 6] = [
        ("leaf node edited", |p, n| {
            let v = p["path"][n - 1]["node"]["val"]
                .as_str()
                .unwrap()
                .replace("[5,", "[6,");
            p["path"][n - 1]["node"]["val"] = v.into();
        }),
        ("interior node edited", |p, _| {
            let v = p["path"][1]["node"]["val"]
                .as_str()
                .unwrap()
                .replacen('a', "b", 1);
            p["path"][1]["node"]["val"] = v.into();
        }),
        ("truncated at an interior node", |p, n| {
            p["path"].as_array_mut().unwrap().truncate(n - 1);
        }),
        ("prefix of another id", |p, _| {
            p["path"][0]["prefix"] = "9".into()
        }),
        ("other uid", |p, _| p["uid"] = B.into()),
        ("other root", |p, _| p["root"]["seqno"] = 27934489.into()),
    ];
    for (what, f) in cases {
        let mut p = raw.clone();
        f(&mut p, steps);
        assert!(check_user_reply(&r, A, &p).is_err(), "{what} accepted");
    }
    // The path proves A's leaf, not B's.
    assert!(verify_path(&r.root_hash, B, &raw["path"]).is_err());
}

#[test]
fn reset_chains() {
    let l1 = json!({"ctime": 10, "merkle_root": {"hash_meta": "00", "seqno": 1},
        "prev": {"eldest_kid": "0120", "public_seqno": 4, "reset": null},
        "reset_seqno": 1, "type": 1, "uid": B})
    .to_string();
    let h1 = hex::encode(kbcore::crypto::sha512(l1.as_bytes()));
    let l2 = json!({"ctime": 20, "merkle_root": {"hash_meta": "00", "seqno": 2},
        "prev": {"public_seqno": 7, "reset": h1},
        "reset_seqno": 2, "type": 1, "uid": B})
    .to_string();
    let h2 = hex::encode(kbcore::crypto::sha512(l2.as_bytes()));
    let chain = json!([l1, l2]);
    let r = verify_reset_chain(&json!([2, h2]), &chain).unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[1].public_seqno, 7);
    assert!(verify_reset_chain(&json!([2, h1]), &chain).is_err());
    assert!(verify_reset_chain(&json!([3, h2]), &chain).is_err());
    assert!(verify_reset_chain(&json!([1, h2]), &json!([l2])).is_err());
    assert!(verify_reset_chain(&Value::Null, &chain).is_err());
    assert!(
        verify_reset_chain(&Value::Null, &json!([]))
            .unwrap()
            .is_empty()
    );
}
