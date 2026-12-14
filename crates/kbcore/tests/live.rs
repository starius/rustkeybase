//! Live tests against the real Keybase server. Opt-in: `cargo test -p kbcore --test live -- --ignored`.
//! `login_paper_key` additionally needs KB_USER and KB_PAPERKEY.

use kbcore::api::{Api, Auth, SC_BAD_SESSION, SC_OK, Session};
use kbcore::crypto::SigningKey;
use std::sync::Arc;

#[tokio::test]
#[ignore]
async fn nist_signed_by_unknown_key_is_rejected() {
    let api = Api::new().unwrap();
    // Real uid and paper device id of the test account, but a key that is not on its chain.
    let s = Session::new(
        "87616a9b7d025881c505a97a8558f819",
        "daef329f306db121a1f2ef4c1d41b018",
        SigningKey::from_seed(&[1; 32]),
    );
    let api = api.with_session(Arc::new(s.unwrap()));
    let r = api
        .get_json("sesscheck", &[], Auth::Required, &[SC_OK, SC_BAD_SESSION])
        .await
        .unwrap();
    assert_eq!(r["status"]["code"], SC_BAD_SESSION);
}

#[tokio::test]
#[ignore]
async fn login_paper_key() {
    let (Ok(user), Ok(phrase)) = (std::env::var("KB_USER"), std::env::var("KB_PAPERKEY")) else {
        eprintln!("KB_USER/KB_PAPERKEY not set, skipping");
        return;
    };
    let li = kbcore::client::login_paper_key(&user, &phrase)
        .await
        .unwrap();
    assert_eq!(
        li.user.device_of(&li.paper.sig.kid()).unwrap().typ,
        "backup"
    );
    assert!(li.puks.latest().is_some());
    // A wrong (but well-formed) phrase is not a device of the user.
    let wrong =
        "fiction stomach horror rather gown satisfy liberty tackle obvious couch absurd bike agree";
    assert!(kbcore::client::login_paper_key(&user, wrong).await.is_err());
}
