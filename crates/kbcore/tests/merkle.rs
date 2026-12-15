//! Merkle verification against replies recorded from the live server (tests/data/merkle/):
//! the root at seqno 27934490 with its skip sequence back to the checkpoint, and the paths of the
//! test users A and B, the team rkbt249306, the implicit team of A and B, and the legacy user
//! `max` (uid not derived from the name: proved through the username tree). Plus tampering.

use futures_util::future::BoxFuture;
use kbcore::crypto::Kid;
use kbcore::merkle::{
    Merkle, Reset, Root, RootPin, RootStore, Triple, UserLeaf, check_advance, check_team_reply,
    check_user_reply, verify_path, verify_reset_chain, verify_skip_sequence,
};
use kbcore::team::{check_merkle_leaf, verify_team};
use kbcore::user::{Lookup, User, verify_anchored, verify_chain};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const A: &str = "87616a9b7d025881c505a97a8558f819";
const B: &str = "5620b02c0f303030303f7ffc7cfc0619";
const MAX: &str = "dbb165b7879fe7b1174df73bed0b9500";
const NAMED: &str = "f4f862a71aab7cf1e9cb3bc2f450bd24";
const IMP: &str = "c572860f931a187ca3d7fe555b606e24";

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

fn lookup(file: &str) -> Lookup {
    let them = data(file)["them"].clone();
    Lookup {
        uid: them["id"].as_str().unwrap().into(),
        username: them["basics"]["username"].as_str().unwrap().into(),
        bundles: them["public_keys"]["all_bundles"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|k| Kid::from_hex(k.as_str().unwrap()).ok())
            .collect(),
        pgp: Vec::new(),
    }
}

fn sigs(file: &str) -> Vec<Value> {
    data(file)["sigs"].as_array().unwrap().clone()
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

const WEEK: i64 = 7 * 24 * 3600;

/// An in-memory [`RootStore`] that records its saves (or refuses them, or is slow).
#[derive(Default)]
struct TestStore {
    stored: Mutex<Option<RootPin>>,
    saves: Mutex<Vec<RootPin>>,
    fail: bool,
    delay_ms: u64,
}

impl RootStore for TestStore {
    fn stored(&self) -> Option<RootPin> {
        self.stored.lock().unwrap().clone()
    }

    fn save(&self, pin: RootPin) -> BoxFuture<'static, kbcore::Result<()>> {
        let (fail, delay) = (self.fail, self.delay_ms);
        if !fail {
            self.saves.lock().unwrap().push(pin.clone());
            let mut s = self.stored.lock().unwrap();
            if s.as_ref().is_none_or(|o| o.seqno < pin.seqno) {
                *s = Some(pin);
            }
        }
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            if fail {
                return Err(kbcore::Error::Vault("closed".into()));
            }
            Ok(())
        })
    }
}

fn store(t: TestStore) -> (Merkle, Arc<TestStore>) {
    let t = Arc::new(t);
    (Merkle::with_store(t.clone()), t)
}

fn ahead_of(r: &Root) -> RootPin {
    let mut p = r.pin();
    p.seqno += 1;
    p
}

#[tokio::test]
async fn accepted_roots_are_persisted_before_use() {
    let raw = data("merkle/root.json");
    let r = root();
    let (m, t) = store(TestStore::default());
    m.accept_reply(&raw, r.ctime + 5).await.unwrap();
    assert_eq!(*t.saves.lock().unwrap(), vec![r.pin()]);
    assert_eq!(m.pin(), r.pin());
    // The same root again is not stored again.
    m.accept_reply(&raw, r.ctime + 5).await.unwrap();
    assert_eq!(t.saves.lock().unwrap().len(), 1);

    // A failed save rejects the root: it is neither returned nor the new anchor.
    let (m, _) = store(TestStore {
        fail: true,
        ..Default::default()
    });
    assert!(m.accept_reply(&raw, r.ctime + 5).await.is_err());
    assert_eq!(m.pin(), RootPin::checkpoint());
}

#[tokio::test]
async fn cancelled_saves_still_commit() {
    let raw = data("merkle/root.json");
    let r = root();
    // A slow save whose caller gives up: the save and the in-memory anchor still move together.
    let (m, _) = store(TestStore {
        delay_ms: 100,
        ..Default::default()
    });
    let t = std::time::Duration::from_millis(10);
    assert!(
        tokio::time::timeout(t, m.accept_reply(&raw, r.ctime + 5))
            .await
            .is_err()
    );
    // Waiting for the fetch lock waits for the commit.
    m.accept_reply(&raw, r.ctime + 5).await.unwrap();
    assert_eq!(m.pin(), r.pin());
}

#[tokio::test]
async fn the_durable_root_is_the_floor_on_every_path() {
    let raw = data("merkle/root.json");
    let r = root();
    let api = kbcore::api::Api::new().unwrap();
    // Verified and cached at r; then the vault moves past r (another writer): the equal-anchor
    // path catches up with the vault and refuses r.
    let (m, t) = store(TestStore::default());
    m.accept_reply(&raw, r.ctime + 5).await.unwrap();
    *t.stored.lock().unwrap() = Some(ahead_of(&r));
    assert!(is_merkle_err(m.accept_reply(&raw, r.ctime + 5).await));
    assert_eq!(m.pin(), ahead_of(&r));
    // The cached path checks the vault too: a different root at r's seqno is refused (offline).
    let (m, t) = store(TestStore::default());
    m.accept_reply(&raw, r.ctime + 5).await.unwrap();
    let mut fork = r.pin();
    fork.hash_meta = "00".repeat(32);
    *t.stored.lock().unwrap() = Some(fork);
    assert!(is_merkle_err(kbcore::chat::merkle_root(&api, &m).await));
}

#[tokio::test]
async fn stale_or_rolled_back_roots_are_rejected() {
    let raw = data("merkle/root.json");
    let r = root();
    // Older than the root this client (or a previous session) already accepted.
    let (m, t) = store(TestStore {
        stored: Mutex::new(Some(ahead_of(&r))),
        ..Default::default()
    });
    assert!(is_merkle_err(m.accept_reply(&raw, r.ctime + 5).await));
    assert_eq!(m.pin(), ahead_of(&r));
    assert!(t.saves.lock().unwrap().is_empty());
    // More than a week old: a frozen server.
    let (m, t) = store(TestStore::default());
    assert!(is_merkle_err(
        m.accept_reply(&raw, r.ctime + WEEK + 1).await
    ));
    assert_eq!(m.pin(), RootPin::checkpoint());
    assert!(t.saves.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sending_uses_the_shared_verified_root() {
    let raw = data("merkle/root.json");
    let r = root();
    let api = kbcore::api::Api::new().unwrap();
    // The header root comes from the shared client (so the rollback and age checks above apply
    // to sends too): once accepted and fresh it is used without another fetch.
    let m = Merkle::new(None);
    m.accept_reply(&raw, r.ctime + 5).await.unwrap();
    let h = kbcore::chat::merkle_root(&api, &m).await.unwrap();
    let seqno = kbcore::msgpack::get(&h, "seqno").and_then(|v| v.as_u64());
    assert_eq!(seqno, Some(r.seqno));
    let hash = kbcore::msgpack::get(&h, "hash").and_then(|v| v.as_slice());
    assert_eq!(hash, Some(&r.root_hash[..]));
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
// Users

#[test]
fn user_a_is_anchored() {
    let leaf = check_user_reply(&root(), A, &data("merkle/path_a.json")).unwrap();
    assert_eq!(leaf.username, "rkba249306");
    assert_eq!(leaf.tail.unwrap().seqno, 5);
    assert!(leaf.resets.is_empty());
    let u = verify_anchored(
        &lookup("live/lookup_a.json"),
        &sigs("live/sigs_a.json"),
        None,
        &leaf,
    )
    .unwrap();
    assert_eq!(u.eldest, leaf.eldest);
    assert_eq!(u.tail.unwrap().0, 5);
}

#[test]
fn user_b_is_anchored_and_old_chains_are_refused() {
    let leaf = check_user_reply(&root(), B, &data("merkle/path_b.json")).unwrap();
    let lk = lookup("merkle/lookup_b.json");
    let u = verify_anchored(&lk, &sigs("merkle/sigs_b.json"), None, &leaf).unwrap();
    assert_eq!(u.tail.unwrap().0, 5);
    // The chain recorded earlier (3 links) is what a server hiding B's new device would serve.
    assert!(is_merkle_err(verify_anchored(
        &lk,
        &sigs("live/sigs_b.json"),
        None,
        &leaf
    )));
    // Links after the leaf are not anchored yet and are dropped.
    let mut short = leaf.clone();
    let three = verify_chain(
        &lk.uid,
        &lk.username,
        &sigs("live/sigs_b.json"),
        &lk.bundles,
        None,
    )
    .unwrap();
    let (s, id) = three.tail.unwrap();
    short.tail = Some(Triple {
        seqno: s,
        link_id: id,
    });
    let u = verify_anchored(&lk, &sigs("merkle/sigs_b.json"), None, &short).unwrap();
    assert_eq!(u.tail.unwrap().0, 3);
    // A leaf for someone else.
    let a = check_user_reply(&root(), A, &data("merkle/path_a.json")).unwrap();
    assert!(is_merkle_err(verify_anchored(
        &lk,
        &sigs("merkle/sigs_b.json"),
        None,
        &a
    )));
}

fn b_leaf() -> (Lookup, Vec<Value>, UserLeaf) {
    let leaf = check_user_reply(&root(), B, &data("merkle/path_b.json")).unwrap();
    (
        lookup("merkle/lookup_b.json"),
        sigs("merkle/sigs_b.json"),
        leaf,
    )
}

#[test]
fn leaf_disagreements_are_rejected() {
    let (lk, links, leaf) = b_leaf();
    // Forked: same seqno, another link id.
    let mut fork = leaf.clone();
    fork.tail.as_mut().unwrap().link_id[0] ^= 1;
    assert!(is_merkle_err(verify_anchored(&lk, &links, None, &fork)));
    // Another eldest key in the tree than in the chain.
    let mut eldest = leaf.clone();
    eldest.eldest = Some(Kid::from_hex(&format!("0120{}0a", "11".repeat(32))).unwrap());
    assert!(is_merkle_err(verify_anchored(&lk, &links, None, &eldest)));
    // A reset after the current subchain started.
    let mut reset = leaf.clone();
    reset.resets = vec![Reset {
        reset_seqno: 1,
        delete: false,
        public_seqno: 2,
        ctime: 0,
        merkle_seqno: 0,
    }];
    assert!(is_merkle_err(verify_anchored(&lk, &links, None, &reset)));
    // TOFU pins still apply on top.
    let pin = Kid::from_hex(&format!("0120{}0a", "22".repeat(32))).unwrap();
    assert!(matches!(
        verify_anchored(&lk, &links, Some(&pin), &leaf),
        Err(kbcore::Error::PinMismatch(_))
    ));
}

#[test]
fn reset_leaf_means_no_keys() {
    let (lk, links, leaf) = b_leaf();
    let mut reset = leaf.clone();
    reset.eldest = None;
    let u: User = verify_anchored(&lk, &links, None, &reset).unwrap();
    assert!(u.eldest.is_none() && u.keys.is_empty() && u.puks.is_empty());
    assert_eq!(u.subchain_start, 0);
    // A reset user is never a key box recipient.
    assert!(kbcore::user::box_recipient(&u, &format!("{B}%1")).is_err());
    let full = verify_anchored(&lk, &links, None, &leaf).unwrap();
    assert!(kbcore::user::box_recipient(&full, &format!("{B}%1")).is_ok());
    assert!(kbcore::user::box_recipient(&full, &format!("{B}%3")).is_err());
}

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

// ---------------------------------------------------------------------------------------------
// Teams

fn users() -> HashMap<String, User> {
    [
        ("live/lookup_a.json", "live/sigs_a.json"),
        ("merkle/lookup_b.json", "merkle/sigs_b.json"),
    ]
    .into_iter()
    .map(|(l, s)| {
        let lk = lookup(l);
        let u = verify_chain(&lk.uid, &lk.username, &sigs(s), &lk.bundles, None).unwrap();
        (u.uid.clone(), u)
    })
    .collect()
}

#[test]
fn teams_are_anchored() {
    let r = root();
    for (id, path, team) in [
        (NAMED, "merkle/path_team.json", "team/team_t.json"),
        (IMP, "merkle/path_imp.json", "team/imp_team.json"),
    ] {
        let leaf = check_team_reply(&r, id, false, &data(path)).unwrap();
        assert_eq!(leaf.last_hidden_seqno, Some(0));
        let t = verify_team(&data(team), id, false, &users()).unwrap();
        check_merkle_leaf(&t, &leaf, true).unwrap();
        // A public lookup of a private team finds no public chain.
        let public = check_team_reply(&r, id, true, &data(path)).unwrap();
        assert!(is_merkle_err(check_merkle_leaf(&t, &public, false)));
    }
}

#[test]
fn team_rollback_and_withholding_are_detected() {
    let leaf = check_team_reply(&root(), NAMED, false, &data("merkle/path_team.json")).unwrap();
    // The server hides the last link (A's re-add) from us.
    let mut raw = data("team/team_t.json");
    raw["chain"].as_array_mut().unwrap().pop();
    let t = verify_team(&raw, NAMED, false, &users()).unwrap();
    assert!(is_merkle_err(check_merkle_leaf(&t, &leaf, true)));
    // The server promises hidden links it does not serve.
    let t = verify_team(&data("team/team_t.json"), NAMED, false, &users()).unwrap();
    let mut promised = leaf.clone();
    promised.last_hidden_seqno = Some(1);
    assert!(is_merkle_err(check_merkle_leaf(&t, &promised, true)));
    // With a session the server must say how long the hidden chain is.
    let mut silent = leaf.clone();
    silent.last_hidden_seqno = None;
    assert!(is_merkle_err(check_merkle_leaf(&t, &silent, true)));
    check_merkle_leaf(&t, &silent, false).unwrap();
}

#[test]
fn box_recipients_of_a_rotation() {
    let us = users();
    let t = verify_team(&data("team/team_t.json"), NAMED, false, &us).unwrap();
    let all = t.box_recipients(&Default::default(), &us).unwrap();
    assert_eq!(all.len(), 2);
    let removing: std::collections::BTreeSet<String> = [format!("{A}%1")].into();
    let rest = t.box_recipients(&removing, &us).unwrap();
    assert_eq!(rest.keys().collect::<Vec<_>>(), vec![&format!("{B}%1")]);
    // A recipient that was not loaded (fresh) is an error, not a silent skip.
    let only_a: HashMap<String, User> = us.into_iter().filter(|(k, _)| k == A).collect();
    assert!(t.box_recipients(&Default::default(), &only_a).is_err());
}
