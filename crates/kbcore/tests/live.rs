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

/// User search and opening 1:1 / group chats through the façade. KB_PEERS (comma-separated,
/// default `rkbb249306`) names users whose chat with us is opened; a chat that does not exist
/// yet is created (implicit team and conversation).
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn client_new_conversation() {
    use kbcore::client::{Client, MsgBody};
    let (Ok(user), Ok(phrase)) = (std::env::var("KB_USER"), std::env::var("KB_PAPERKEY")) else {
        eprintln!("KB_USER/KB_PAPERKEY not set, skipping");
        return;
    };
    let peers: Vec<String> = std::env::var("KB_PEERS")
        .unwrap_or_else(|_| "rkbb249306".into())
        .split(',')
        .map(String::from)
        .collect();
    let dir = std::env::temp_dir().join(format!("kbcore-live-nc-{}", std::process::id()));
    let c = Client::new(dir.join("vault.bin"));
    c.create_vault("correct horse").await.unwrap();
    c.login(&user, &phrase, kbcore::client::LoginMode::PaperOnly)
        .await
        .unwrap();

    let hits = c.search_users(&peers[0]).await.unwrap();
    assert!(hits.iter().any(|h| h.username == peers[0]), "{hits:?}");

    let s = c.new_conversation(&peers).await.unwrap();
    eprintln!("{s:?}");
    assert_eq!(s.error, None);
    let mut want: Vec<String> = peers.iter().chain([&user]).cloned().collect();
    want.sort();
    want.dedup();
    let mut got = s.participants.clone();
    got.sort();
    assert_eq!(got, want);
    // Opening it again finds the same conversation.
    assert_eq!(c.new_conversation(&peers).await.unwrap().id, s.id);

    let text = format!(
        "new-conversation live test {}",
        hex::encode(&rand_bytes()[..4])
    );
    let sent = c.send(&s.id, rand_bytes(), &text, None).await.unwrap();
    assert_eq!(sent.body, MsgBody::Text(text));

    assert!(
        c.new_conversation(&["no_such_user_x9q".into()])
            .await
            .is_err()
    );
    assert!(
        c.new_conversation(&["someone@twitter".into()])
            .await
            .is_err()
    );
    c.logout().await.unwrap();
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

/// An interrupted provisioning (device keys saved as pending, never posted) is finished on the
/// next start: the pending device is posted with the stored paper key, then the phrase is
/// dropped. Creates a device named KB_RESUME_DEVICE: revoke it afterwards.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn resume_pending_provisioning() {
    use kbcore::client::Client;
    use kbcore::vault::{SecretString, StoredDevice, Vault, VaultState};
    let (Ok(user), Ok(phrase), Ok(name)) = (
        std::env::var("KB_USER"),
        std::env::var("KB_PAPERKEY"),
        std::env::var("KB_RESUME_DEVICE"),
    ) else {
        eprintln!("KB_USER/KB_PAPERKEY/KB_RESUME_DEVICE not set, skipping");
        return;
    };
    let li = kbcore::client::login_paper_key(&user, &phrase)
        .await
        .unwrap();
    let dev = kbcore::provision::NewDevice::generate(&name);
    let dir = std::env::temp_dir().join(format!("kbcore-resume-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.bin");
    let state = VaultState {
        username: li.user.username.clone(),
        uid: li.user.uid.clone(),
        device_id: li.device_id.clone(),
        paper_phrase: SecretString::new(phrase.clone()),
        device: Some(StoredDevice::new(&dev.id, &dev.name, &dev.keys)),
        ..Default::default()
    };
    Vault::create(&path, "correct horse", &state).unwrap();
    let c = Client::new(path.clone());
    c.unlock("correct horse").await.unwrap().unwrap();
    let d = c.device().await.unwrap();
    assert!(d.pending);
    assert!(!c.inbox().await.unwrap().is_empty());
    let d = c.device().await.unwrap();
    assert!(!d.pending && !d.paper_only && d.name == name);
    c.lock().await;
    let (_, st) = Vault::open(&path, "correct horse").unwrap();
    assert!(st.paper_phrase.expose().is_empty());
    assert_eq!(st.device_id, dev.id);
    let _ = std::fs::remove_dir_all(&dir);
}
