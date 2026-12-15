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
    assert_eq!(li.user.device_of(&li.keys.sig.kid()).unwrap().typ, "backup");
    assert!(li.puks.latest().is_some());
    // A wrong (but well-formed) phrase is not a device of the user.
    let wrong =
        "fiction stomach horror rather gown satisfy liberty tackle obvious couch absurd bike agree";
    assert!(kbcore::client::login_paper_key(&user, wrong).await.is_err());
}

/// The GUI façade end to end: vault, login, inbox, thread, send (+ retry), push, lock/unlock.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn client_facade() {
    use kbcore::client::{Client, Event, MsgBody, VaultPresence, Verification};
    let (Ok(user), Ok(phrase)) = (std::env::var("KB_USER"), std::env::var("KB_PAPERKEY")) else {
        eprintln!("KB_USER/KB_PAPERKEY not set, skipping");
        return;
    };
    let dir = std::env::temp_dir().join(format!("kbcore-live-{}", std::process::id()));
    let c = Client::new(dir.join("vault.bin"));
    assert_eq!(c.vault_state(), VaultPresence::Missing);
    c.create_vault("correct horse").await.unwrap();
    c.login(&user, &phrase, kbcore::client::LoginMode::PaperOnly)
        .await
        .unwrap();
    let mut events = c.subscribe();

    let inbox = c.inbox().await.unwrap();
    for s in &inbox {
        eprintln!("{s:?}");
        assert_eq!(s.error, None);
    }
    let conv = inbox
        .iter()
        .find(|s| !s.is_team)
        .expect("a 1:1 conversation");
    let thread = c.thread(&conv.id).await.unwrap();
    assert!(
        thread
            .iter()
            .any(|m| m.verification == Verification::Verified)
    );

    let outbox: [u8; 16] = rand_bytes();
    let text = format!("façade live test {}", hex::encode(&outbox[..4]));
    let sent = c.send(&conv.id, outbox, &text, None).await.unwrap();
    assert_eq!(sent.body, MsgBody::Text(text.clone()));
    assert_eq!(
        c.send(&conv.id, outbox, &text, None).await.unwrap().id,
        sent.id
    );
    c.mark_read(&conv.id, sent.id).await.unwrap();

    // Our own message comes back as a push.
    let pushed = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if let Event::NewMessage(id, m) = events.recv().await.unwrap()
                && id == conv.id
                && m.id == sent.id
            {
                return m;
            }
        }
    })
    .await
    .expect("push of the sent message");
    assert_eq!(pushed.body, MsgBody::Text(text));

    // Lock, unlock (session restarts lazily from the vault), change password.
    c.lock().await;
    assert!(c.thread(&conv.id).await.is_err());
    assert!(c.unlock("wrong").await.is_err());
    assert_eq!(
        c.unlock("correct horse").await.unwrap().unwrap().username,
        user
    );
    assert!(
        c.thread(&conv.id)
            .await
            .unwrap()
            .iter()
            .any(|m| m.id == sent.id)
    );
    // Lock while the lazy session start-up is in flight: it is cancelled.
    c.lock().await;
    c.unlock("correct horse").await.unwrap();
    let pending = tokio::spawn({
        let (c, id) = (c.clone(), conv.id.clone());
        async move { c.thread(&id).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    c.lock().await;
    assert!(pending.await.unwrap().is_err());
    c.unlock("correct horse").await.unwrap();
    c.change_password("battery staple").await.unwrap();
    c.lock().await;
    assert!(c.unlock("correct horse").await.is_err());
    c.unlock("battery staple").await.unwrap();
    c.logout().await.unwrap();
    assert_eq!(c.vault_state(), VaultPresence::Missing);
    let _ = std::fs::remove_dir_all(dir);
}

fn rand_bytes() -> [u8; 16] {
    let mut b = [0; 16];
    getrandom::fill(&mut b).unwrap();
    b
}

/// Prints pushed message updates for 60 s (run while editing/reacting from another device).
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn client_watch_updates() {
    use kbcore::client::{Client, Event};
    let (Ok(user), Ok(phrase)) = (std::env::var("KB_USER"), std::env::var("KB_PAPERKEY")) else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("kbcore-watch-{}", std::process::id()));
    let c = Client::new(dir.join("vault.bin"));
    c.create_vault("correct horse").await.unwrap();
    c.login(&user, &phrase, kbcore::client::LoginMode::PaperOnly)
        .await
        .unwrap();
    let mut events = c.subscribe();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        while let Ok(ev) = events.recv().await {
            if let Event::NewMessage(..) | Event::Changed(..) = ev {
                println!("{ev:?}");
            }
        }
    })
    .await;
    c.logout().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
