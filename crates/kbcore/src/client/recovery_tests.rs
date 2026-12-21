//! Offline persistence tests. Use real encrypted vaults and independent client lifetimes.

use super::*;
use crate::attachments::FileVersion;
use crate::recovery as saved;
use crate::vault::KdfParams;
use std::fs;
use tokio::time::timeout;

const PASSWORD: &str = "synthetic recovery password";
const CHAT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OUT: [u8; 16] = [7; 16];
const WAIT: Duration = Duration::from_secs(10);

struct Fixture {
    dir: PathBuf,
    client: Client,
}

impl Fixture {
    async fn new(account: u8) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "kb-recovery-{}", hex::encode(crate::crypto::random_bytes::<8>())
        ));
        let path = dir.join("vault.bin");
        let state = VaultState {
            username: format!("synthetic_{account}"),
            uid: hex::encode([account; 16]),
            device_id: hex::encode([account + 10; 16]),
            ..Default::default()
        };
        drop(Vault::create_with(&path, PASSWORD, &state, KdfParams {
            m_cost_kib: 64, t_cost: 1, p_cost: 1,
        }).unwrap());
        let client = Client::new(path);
        client.unlock(PASSWORD).await.unwrap();
        Self { dir, client }
    }

    async fn restart(&mut self) {
        self.client.lock().await;
        self.client = Client::new(self.client.path.clone());
        self.client.unlock(PASSWORD).await.unwrap();
    }

    async fn finish(self) {
        self.client.lock().await;
        fs::remove_dir_all(self.dir).unwrap();
    }
}

fn work(text: &str) -> Snapshot {
    let mut snapshot = Snapshot::default();
    snapshot.conversations.insert(CHAT.into(), saved::Conversation {
        draft: saved::Draft {
            text: SecretString::new(text.into()),
            compose: Some(saved::Compose::Edit(81)),
        },
        stash: Some(saved::Draft {
            text: SecretString::new("ordinary reply draft".into()),
            compose: Some(saved::Compose::Reply(72)),
        }),
        edits: vec![saved::Edit { target: 73, text: SecretString::new("unconfirmed edit".into()) }],
        outgoing: vec![saved::Outgoing {
            id: OUT, text: SecretString::new("pending outgoing message".into()), reply_to: Some(12),
            rejected: false, reply_unavailable: false, cleared: false,
        }],
        ..Default::default()
    });
    snapshot
}

fn attach(snapshot: &mut Snapshot, path: PathBuf) {
    fs::write(&path, b"synthetic file data").unwrap();
    let version = FileVersion::from_metadata(&fs::metadata(&path).unwrap());
    let chat = snapshot.conversations.get_mut(CHAT).unwrap();
    chat.attachment = Some(saved::Attachment {
        files: vec![(path.clone(), SecretString::new("staged caption".into()))],
        index: 0,
        path: SecretString::default(),
        versions: [(path.clone(), version)].into(),
    });
    chat.uploads.push(saved::Upload {
        id: [8; 16], path, title: SecretString::new("unconfirmed caption".into()),
        version: Some(version),
    });
}

#[tokio::test]
async fn encrypted_restart_keeps_work_separate_from_history_and_other_accounts() {
    let mut a = Fixture::new(1).await;
    let mut b = Fixture::new(2).await;
    a.client.set_cache_enabled(false).await.unwrap();
    let marker = "distinct synthetic composer text for account one";
    let mut first = work(marker);
    attach(&mut first, a.dir.join("private-fixture-name.txt"));
    let second = work("same chat and outgoing ID in another account");
    a.client.checkpoint_recovery(first.clone()).await.unwrap();
    assert!(b.client.recovered_work().unwrap().conversations.is_empty());
    b.client.checkpoint_recovery(second.clone()).await.unwrap();
    a.client.clear_cache().await.unwrap();
    let bytes = fs::read(&a.client.path).unwrap();
    for plaintext in [marker, "staged caption", "private-fixture-name.txt", "pending outgoing message"] {
        assert!(!bytes.windows(plaintext.len()).any(|w| w == plaintext.as_bytes()));
        assert!(!format!("{first:?}").contains(plaintext));
    }
    a.restart().await;
    b.restart().await;
    assert_eq!(a.client.recovered_work().unwrap(), first);
    assert_eq!(b.client.recovered_work().unwrap(), second);
    let (store, session, _) = a.client.current().await.unwrap();
    assert!(session.get().is_none(), "local recovery must not start a session");
    assert!(store.read(|d| d.cache.off && d.cache.key.expose().is_empty()));
    assert!(!store.cache_dir().exists());

    // A valid encrypted record copied under another identity cannot be installed.
    for change_account in [false, true] {
        store.update(|d| {
            d.recovery.uid = if change_account { "ff".repeat(16) } else { d.uid.clone() };
            d.recovery.device_id = if change_account { d.device_id.clone() } else { "ff".repeat(16) };
            Ok(true)
        }).await.unwrap();
        assert!(a.client.recovered_work().unwrap().conversations.is_empty());
    }
    b.client.checkpoint_recovery(Snapshot::default()).await.unwrap();
    b.restart().await;
    assert!(b.client.recovered_work().unwrap().conversations.is_empty());
    a.finish().await;
    b.finish().await;
}

#[tokio::test]
async fn lock_drains_the_newest_dropped_checkpoint_and_wipes_the_retired_store() {
    let f = Fixture::new(1).await;
    let store = f.client.current().await.unwrap().0;
    let blocked = store.writer.lock().await;
    let first = f.client.checkpoint_recovery(work("first revision"));
    // Let the worker take the first revision and block behind a different vault write.
    timeout(WAIT, async {
        while store.recovery.queue.lock().unwrap().pending.is_some() {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let middle = f.client.checkpoint_recovery(work("superseded revision"));
    let latest = work("last edit just before lock");
    drop(f.client.checkpoint_recovery(latest.clone()));
    let client = f.client.clone();
    let mut closed = store.cancel.subscribe();
    let locking = tokio::spawn(async move { client.lock().await });
    timeout(WAIT, closed.wait_for(|value| *value)).await.unwrap().unwrap();
    assert!(!locking.is_finished());
    assert!(f.client.recovered_work().is_err());
    let late = f.client.checkpoint_recovery(work("late old-account snapshot"));
    drop(blocked);
    timeout(WAIT, async {
        first.await.unwrap();
        middle.await.unwrap();
        locking.await.unwrap();
    }).await.unwrap();
    assert!(store.read(|d| d.recovery == Stored::default()));
    f.client.unlock(PASSWORD).await.unwrap();
    assert!(late.await.is_err(), "a deferred ticket must not attach to the next unlock");
    assert_eq!(f.client.recovered_work().unwrap(), latest);
    f.finish().await;
}

#[tokio::test]
async fn failed_checkpoint_tickets_stay_failed_but_repaired_storage_accepts_new_edits() {
    let f = Fixture::new(1).await;
    let before = work("last known good draft");
    f.client.checkpoint_recovery(before.clone()).await.unwrap();
    let backup = f.dir.join("saved-vault");
    fs::rename(&f.client.path, &backup).unwrap();
    // Make the final rename fail portably, even when tests run as root.
    fs::create_dir(&f.client.path).unwrap();
    let older = f.client.checkpoint_recovery(work("unsaved revision"));
    let newer = f.client.checkpoint_recovery(work("newer unsaved revision"));
    assert!(timeout(WAIT, newer).await.unwrap().is_err());
    assert!(f.client.recovery_write_failed() && !f.client.vault_write_failed());
    assert_eq!(f.client.recovered_work().unwrap(), before);
    fs::remove_dir(&f.client.path).unwrap();
    fs::rename(backup, &f.client.path).unwrap();
    let repaired = work("saved after the disk was repaired");
    f.client.checkpoint_recovery(repaired.clone()).await.unwrap();
    assert!(timeout(WAIT, older).await.unwrap().is_err());
    f.client.lock().await;
    f.client.unlock(PASSWORD).await.unwrap();
    assert_eq!(f.client.recovered_work().unwrap(), repaired);
    assert!(f.client.recovery_write_failed(), "lock must not swallow a failed final save");
    f.client.acknowledge_recovery_failure();
    assert!(!f.client.recovery_write_failed());
    f.finish().await;
}

#[tokio::test]
async fn a_failed_directory_sync_preserves_the_published_work_and_pauses_new_writes() {
    let f = Fixture::new(1).await;
    let store = f.client.current().await.unwrap().0;
    store.vault.lock().unwrap().fail_directory_sync_once();
    let published = work("published but durability unconfirmed");
    assert!(f.client.checkpoint_recovery(published.clone()).await.is_err());
    assert!(f.client.vault_write_failed() && f.client.recovery_write_failed());
    assert!(f.client.checkpoint_recovery(work("must not overwrite")).await.is_err());
    f.client.lock().await;
    f.client.unlock(PASSWORD).await.unwrap();
    assert_eq!(f.client.recovered_work().unwrap(), published);
    assert!(f.client.recovery_write_failed());
    f.finish().await;
}

async fn offline_session() -> (Fixture, Arc<Store>, Arc<Online>) {
    let (dir, client, store, online) = crate::client::revoked::tests::fixture().await;
    // The disconnected revocation fixture has a device but no active-device field.
    store.update(|d| {
        d.device_id.clone_from(&online.device_id);
        Ok(true)
    }).await.unwrap();
    (Fixture { dir, client }, store, online)
}

async fn drain(store: &Store) {
    drop(timeout(WAIT, store.recovery.fence.write()).await.unwrap());
}

fn assert_cleared(row: &saved::Outgoing) {
    assert_eq!(row.id, OUT);
    assert!(row.cleared && row.text.expose().is_empty() && row.reply_to.is_none());
    assert!(!row.rejected && !row.reply_unavailable);
}

#[tokio::test]
async fn an_exploding_send_scrubs_only_its_chat_and_id_even_after_a_stale_checkpoint() {
    let (f, store, online) = offline_session().await;
    let mut stale = work("ordinary work in the same chat");
    let another = stale.conversations[CHAT].clone();
    stale.conversations.insert(OTHER.into(), another.clone());
    let mut second = another.outgoing[0].clone();
    second.id = [9; 16];
    stale.conversations.get_mut(CHAT).unwrap().outgoing.push(second.clone());
    f.client.checkpoint_recovery(stale.clone()).await.unwrap();
    let conv = hex::decode(CHAT).unwrap();
    online.clear_recovery_outgoing(&conv, &OUT).await.unwrap();
    assert_cleared(&f.client.recovered_work().unwrap().conversations[CHAT].outgoing[0]);
    // A held GUI copy can finish later than the core's per-message retention decision.
    drop(f.client.checkpoint_recovery(stale));
    f.client.lock().await;
    assert!(store.read(|d| d.recovery == Stored::default()));
    f.client.unlock("offline test password").await.unwrap();
    let snapshot = f.client.recovered_work().unwrap();
    let here = &snapshot.conversations[CHAT];
    assert_cleared(&here.outgoing[0]);
    assert_eq!(here.outgoing[1], second);
    assert_eq!(here.draft, another.draft);
    assert_eq!(snapshot.conversations[OTHER], another);
    f.finish().await;
}

#[tokio::test]
async fn policy_purge_survives_relaxation_and_scrubs_already_admitted_work() {
    let (f, store, online) = offline_session().await;
    let mut forced = chat::tests::fixture().conv;
    forced.id = hex::decode(CHAT).unwrap();
    forced.visibility = chat::VISIBILITY_PRIVATE;
    forced.retention.conv = Some(chat::retention::Policy::Ephemeral(60));
    let mut ordinary = forced.clone();
    ordinary.retention = Default::default();
    // No saved work is normal on first unlock. A policy-only transition is a no-op.
    online.recovery_retention_policy(&forced);
    drain(&store).await;
    assert!(!f.client.recovery_write_failed());
    online.recovery_retention_policy(&ordinary);

    let mut stale = work("ordinary draft before retention tightened");
    attach(&mut stale, f.dir.join("attachment-before-policy.txt"));
    let unrelated = stale.conversations[CHAT].clone();
    stale.conversations.insert(OTHER.into(), unrelated.clone());
    f.client.checkpoint_recovery(stale.clone()).await.unwrap();
    drain(&store).await;
    let blocked = store.writer.lock().await;
    online.recovery_retention_policy(&forced);
    // The metadata worker has taken the purge request but cannot yet commit.
    timeout(WAIT, async {
        while store.recovery.queue.lock().unwrap().policy_scrub {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let delayed = f.client.checkpoint_recovery(stale.clone());
    online.recovery_retention_policy(&ordinary);
    drop(blocked);
    timeout(WAIT, delayed).await.unwrap().unwrap();
    drain(&store).await;
    let snapshot = f.client.recovered_work().unwrap();
    let here = &snapshot.conversations[CHAT];
    assert!(here.cleared_exploding_work);
    assert!(here.draft == saved::Draft::default() && here.stash.is_none() && here.edits.is_empty());
    assert!(here.attachment.is_none() && here.uploads.is_empty());
    assert_cleared(&here.outgoing[0]);
    assert_eq!(snapshot.conversations[OTHER], unrelated);

    // Relaxation allows new drafts. It cannot revive a cleared delivery ID.
    let fresh = saved::Draft { text: SecretString::new("new ordinary draft".into()), compose: None };
    stale.conversations.get_mut(CHAT).unwrap().draft = fresh.clone();
    f.client.checkpoint_recovery(stale.clone()).await.unwrap();
    // An earlier send prepared under forced retention may finish after policy
    // relaxation. Its exact outgoing ID stays cleared without re-tightening the
    // chat or destroying newly ordinary composer work.
    online.clear_recovery_outgoing(&forced.id, &OUT).await.unwrap();
    let snapshot = f.client.recovered_work().unwrap();
    assert_eq!(snapshot.conversations[CHAT].draft, fresh);
    stale.conversations.get_mut(CHAT).unwrap().draft.text = SecretString::new("another new ordinary draft".into());
    f.client.checkpoint_recovery(stale).await.unwrap();
    assert_eq!(f.client.recovered_work().unwrap().conversations[CHAT].draft.text.expose(), "another new ordinary draft");
    assert_cleared(&snapshot.conversations[CHAT].outgoing[0]);
    // No subsequent GUI update is needed to purge an already committed draft.
    online.recovery_retention_policy(&forced);
    f.client.lock().await;
    f.client.unlock("offline test password").await.unwrap();
    let after_lock = f.client.recovered_work().unwrap();
    assert!(after_lock.conversations[CHAT].draft.text.expose().is_empty());
    assert_eq!(after_lock.conversations[OTHER], unrelated);
    assert!(!f.client.recovery_write_failed());
    f.finish().await;
}

#[cfg(unix)]
#[tokio::test]
async fn a_non_utf8_attachment_path_round_trips_without_losing_other_work() {
    use std::os::unix::ffi::OsStringExt;
    let mut f = Fixture::new(1).await;
    let mut snapshot = work("ordinary unrelated draft");
    let name = std::ffi::OsString::from_vec(b"fixture-\xff.txt".to_vec());
    attach(&mut snapshot, f.dir.join(name));
    f.client.checkpoint_recovery(snapshot.clone()).await.unwrap();
    f.restart().await;
    assert_eq!(f.client.recovered_work().unwrap(), snapshot);
    f.finish().await;
}
