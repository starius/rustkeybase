//! Sigchain replay against the NaCl-only vectors from keybase-test-vectors (`ChainTests`), plus real
//! chains of the live test accounts.

use kbcore::crypto::Kid;
use kbcore::user::{User, verify_chain};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

fn data(name: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn run(input: &Value, eldest_label: Option<&str>) -> kbcore::Result<User> {
    let keys: HashSet<Kid> = input["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| Kid::from_hex(k.as_str().unwrap()).unwrap())
        .collect();
    let eldest =
        eldest_label.map(|l| Kid::from_hex(input["label_kids"][l].as_str().unwrap()).unwrap());
    verify_chain(
        input["uid"].as_str().unwrap(),
        input["username"].as_str().unwrap(),
        input["chain"].as_array().unwrap(),
        &keys,
        eldest.as_ref(),
    )
}

#[test]
fn keybase_chain_test_vectors() {
    let tests = data("chain/tests.json");
    let mut failures = Vec::new();
    for (name, t) in tests["tests"].as_object().unwrap() {
        let input = data(&format!("chain/{}", t["input"].as_str().unwrap()));
        let res = run(&input, t["eldest"].as_str());
        match (t.get("err_type"), res) {
            (Some(e), Ok(_)) => failures.push(format!("{name}: expected {e}, got Ok")),
            (None, Err(e)) => failures.push(format!("{name}: unexpected error {e}")),
            (Some(_), Err(_)) => {}
            (None, Ok(u)) => {
                let count = |sib: bool| {
                    u.keys
                        .values()
                        .filter(|k| k.sibkey == sib && k.status == kbcore::user::KeyStatus::Active)
                        .count() as u64
                };
                for (field, got) in [("sibkeys", count(true)), ("subkeys", count(false))] {
                    if let Some(want) = t[field].as_u64()
                        && want != got
                    {
                        failures.push(format!("{name}: {field} {got} != {want}"));
                    }
                }
                if let Some(seqno) = t["eldest_seqno"].as_u64()
                    && seqno != u.subchain_start
                {
                    failures.push(format!(
                        "{name}: subchain starts at {} not {seqno}",
                        u.subchain_start
                    ));
                }
                // Past incarnations (Go's `PastIncarnations`): each earlier subchain replayed on
                // its own, with its own active keys.
                let want = t["previous_subchains"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let got: Vec<(u64, u64, u64)> = u
                    .past
                    .iter()
                    .map(|p| {
                        let n = |sib: bool| {
                            p.keys
                                .values()
                                .filter(|k| {
                                    k.sibkey == sib && k.status == kbcore::user::KeyStatus::Active
                                })
                                .count() as u64
                        };
                        (p.subchain_start, n(true), n(false))
                    })
                    .collect();
                let want: Vec<(u64, u64, u64)> = want
                    .iter()
                    .map(|w| {
                        (
                            w["eldest_seqno"].as_u64().unwrap(),
                            w["sibkeys"].as_u64().unwrap(),
                            w["subkeys"].as_u64().unwrap(),
                        )
                    })
                    .collect();
                if got != want {
                    failures.push(format!("{name}: past incarnations {got:?} != {want:?}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn live_account_chains() {
    for (who, sibkeys, puk_gen) in [("a", 2, 1), ("b", 1, 1)] {
        let lookup = data(&format!("live/lookup_{who}.json"));
        let sigs = data(&format!("live/sigs_{who}.json"));
        let them = &lookup["them"];
        let keys: HashSet<Kid> = them["public_keys"]["all_bundles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| Kid::from_hex(k.as_str().unwrap()).unwrap())
            .collect();
        let u = verify_chain(
            them["id"].as_str().unwrap(),
            them["basics"]["username"].as_str().unwrap(),
            sigs["sigs"].as_array().unwrap(),
            &keys,
            None,
        )
        .unwrap();
        assert_eq!(
            u.keys.values().filter(|k| k.sibkey).count(),
            sibkeys,
            "{who}"
        );
        assert_eq!(u.latest_puk().unwrap().generation, puk_gen);
        assert_eq!(
            u.eldest.as_ref().unwrap().to_hex(),
            them["public_keys"]["eldest_kid"].as_str().unwrap()
        );

        // A different pinned eldest key is an explicit pin error, never a silent reset.
        let other = Kid::from_hex(&format!("0120{}0a", "11".repeat(32))).unwrap();
        let r = verify_chain(
            them["id"].as_str().unwrap(),
            them["basics"]["username"].as_str().unwrap(),
            sigs["sigs"].as_array().unwrap(),
            &keys,
            Some(&other),
        );
        assert!(matches!(r, Err(kbcore::Error::PinMismatch(_))), "{who}");

        // Tampering with any link breaks verification.
        let mut bad = sigs["sigs"].as_array().unwrap().clone();
        let last = bad.len() - 1;
        let p = bad[last]["payload_json"]
            .as_str()
            .unwrap()
            .replace("\"ctime\":", "\"ctime\":1");
        bad[last]["payload_json"] = Value::String(p);
        assert!(
            verify_chain(
                them["id"].as_str().unwrap(),
                them["basics"]["username"].as_str().unwrap(),
                &bad,
                &keys,
                None
            )
            .is_err()
        );
    }
}
