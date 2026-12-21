//! Attachments on the client façade: previews, downloads to a chosen file, uploads.

use super::*;
pub use crate::attachments::SaveMode;
use crate::attachments::{self as att, Attachment, OutputFile};
use std::path::{Path, PathBuf};

impl Online {
    /// The attachment of message `msg` as the app shows it: resolved by `chat::resolve_attachment`
    /// over the loaded thread when it holds the message (what was rendered), else over the
    /// verified history back to it.
    async fn attachment(&self, conv: &Conversation, msg: u64) -> Result<Attachment> {
        let loaded = self.loaded.lock().unwrap().get(&conv.id).and_then(|l| {
            l.items
                .contains_key(&msg)
                .then(|| l.items.values().cloned().collect::<Vec<_>>())
        });
        let mut items = match loaded {
            Some(items) => items,
            None => self.history_to(conv, msg).await?.items,
        };
        if !items.iter().any(|i| i.id == msg) {
            // Older than the history bound: the message itself.
            let boxed = chat::get_messages(&self.rpc().await?, &conv.id, &[msg]).await?;
            items.extend(self.unbox(conv, &boxed).await?.items);
        }
        let users = self
            .loaded
            .lock()
            .unwrap()
            .get(&conv.id)
            .map(|l| l.users.clone())
            .unwrap_or_default();
        let mut users = users;
        let uids: BTreeSet<_> = items
            .iter()
            .filter_map(|i| i.msg.as_ref().ok())
            .map(|m| m.sender_uid.clone())
            .collect();
        // A refresh can have invalidated the load cache without replacing the last
        // verified snapshot. Keep that knowledge rather than retrying its failed fetch.
        self.with_latest_users(&uids, &mut users, |_| ());
        for uid in &uids {
            if !users.contains_key(uid)
                && let Ok(u) = self.user(uid).await
            {
                users.insert(uid.clone(), u);
            }
        }
        let team = self.conv_team(conv, 0).await?;
        // The rendered clone may predate a queued sender retry. Recheck both the sender's
        // authorization at message time and the author edit which vouches for a derived
        // cached body. Resolve under the same publication lock, with no awaits afterward.
        self.with_latest_users(&uids, &mut users, |users| {
            cached::refresh_flags(&mut items, users);
            chat::resolve_attachment(&items, msg, Some(&team))
        })
    }

    async fn preview(&self, conv_id: &[u8], msg: u64) -> Result<Zeroizing<Vec<u8>>> {
        let conv = self.conversation(conv_id).await?;
        let rpc = self.rpc().await?;
        let a = self.attachment(&conv, msg).await?;
        let p = a.preview_asset().ok_or_else(|| client_err("no preview"))?;
        att::fetch_preview(&rpc, &conv.id, p).await
    }

    async fn download(
        &self,
        conv_id: &[u8],
        msg: u64,
        dest: &Path,
        mode: SaveMode,
        progress: att::Progress<'_>,
    ) -> Result<(u64, PathBuf)> {
        let conv = self.conversation(conv_id).await?;
        let rpc = self.rpc().await?;
        // Prepare the owned output before the final authorization/provenance check.
        // A rejection drops only this uncommitted file, preserving any existing target.
        let mut out = OutputFile::create(dest, mode).await?;
        let a = self.attachment(&conv, msg).await?;
        let n = att::download_asset(&rpc, &conv.id, &a.object, out.file(), progress).await?;
        let target = out.commit().await?;
        Ok((n, target))
    }

    /// Encrypt and upload the file (and its preview), then post the ATTACHMENT message as Go's
    /// `PostFileAttachment` does: one message, already uploaded.
    async fn upload(
        &self,
        conv_id: &[u8],
        outbox_id: &[u8; 16],
        path: &Path,
        title: &str,
        progress: att::Progress<'_>,
        expected: Option<att::FileVersion>,
    ) -> Result<ChatMessage> {
        // Admission covers conversation/team lookups too. Refresh after waiting, so a
        // retention policy tightened while queued is seen before any file is uploaded.
        let upload = att::upload_slot().await?;
        let conv = self.refresh_conversation(conv_id).await?;
        if conv.forced_lifetime().is_some() {
            return Err(Error::Ephemeral(super::FORCED_ATTACHMENT.into()));
        }
        // Fails early for conversations we cannot post to.
        self.conv_team(&conv, 0).await?;
        let body = att::upload_file_in_slot(
            &self.rpc().await?,
            &conv.id,
            outbox_id,
            path,
            title,
            progress,
            &upload,
            expected,
        )
        .await?;
        let draft = chat::Draft::attachment(body);
        // As for texts: refresh only stale chat state, never throttling or permission
        // refusals. The uploaded body and outbox id are reused; the file is not uploaded again.
        match self.post_shown(conv_id, outbox_id, draft.clone()).await {
            Err(Error::Api { status, .. }) if status.chat_state_can_refresh() => {
                let conv = self.refresh_conversation(conv_id).await?;
                self.invalidate_team(&hex::encode(&conv.tlfid));
                self.post_shown(conv_id, outbox_id, draft).await
            }
            r => r,
        }
    }

    /// Post `draft` and return it as shown.
    async fn post_shown(
        &self,
        conv_id: &[u8],
        outbox_id: &[u8; 16],
        draft: chat::Draft,
    ) -> Result<ChatMessage> {
        let (conv, u) = self.recent(conv_id).await?;
        let item = self.post(&conv, &u, outbox_id, draft, None).await?;
        let mut all = u.items.clone();
        all.push(item.clone());
        let mut shown = self.shown(&conv, &u, &all).await?;
        shown.retain(|m| m.id == item.id);
        shown
            .pop()
            .ok_or_else(|| client_err("the sent message cannot be shown"))
    }
}

impl Client {
    /// The decrypted, verified preview image of attachment message `msg`. Kept in memory only.
    pub async fn attachment_preview(&self, conv: &str, msg: u64) -> Result<Zeroizing<Vec<u8>>> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(timed("preview", o.preview(&id, msg))).await
    }

    /// Download, verify and decrypt attachment `msg` to `dest` (see `SaveMode`). The plaintext
    /// is written (mode 0600) to a temporary file next to the destination, which is renamed into
    /// place once fully verified; on any failure, or if the returned future is dropped, only
    /// the files this download created are removed. Returns the plaintext size and the path
    /// written. `progress(done, total)` counts ciphertext bytes.
    pub async fn download_attachment(
        &self,
        conv: &str,
        msg: u64,
        dest: &Path,
        mode: SaveMode,
        progress: att::Progress<'_>,
    ) -> Result<(u64, PathBuf)> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(o.download(&id, msg, dest, mode, progress)).await
    }

    /// Upload `path` with caption `title` and post it. The same `outbox_id` on a retry never
    /// posts twice. Dropping the future cancels the upload (nothing is posted).
    pub async fn upload_attachment(
        &self,
        conv: &str,
        outbox_id: [u8; 16],
        path: &Path,
        title: &str,
        progress: att::Progress<'_>,
    ) -> Result<ChatMessage> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(o.upload(&id, &outbox_id, path, title, progress, None))
            .await
    }

    /// Upload only the local file version the GUI showed and confirmed.
    pub async fn upload_attachment_versioned(
        &self, conv: &str, outbox_id: [u8; 16], path: &Path, title: &str,
        progress: att::Progress<'_>, expected: att::FileVersion,
    ) -> Result<ChatMessage> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(o.upload(&id, &outbox_id, path, title, progress, Some(expected))).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;
    use crate::user::{KeyInfo, KeyStatus};
    use futures_util::FutureExt;

    struct Fixture {
        dir: PathBuf,
        online: Option<Online>,
        conv: Conversation,
        sender: User,
        kid: Kid,
        attachment: Attachment,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("kb-attachment-check-{}", hex::encode(crate::crypto::random_bytes::<8>())));
            std::fs::create_dir_all(&dir).unwrap();
            let vault = Vault::create_with(&dir.join("vault.bin"), "offline fixture password", &VaultState::default(),
                crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }).unwrap();
            let store = Store::new(vault, VaultState::default());
            let uid = "aa".repeat(16);
            let kid = SigningKey::from_seed(&[4; 32]).kid();
            let mut sender = User { uid: uid.clone(), username: "sender".into(), subchain_start: 1,
                tail: Some((1, [1; 32])), ..Default::default() };
            sender.kid_to_device.insert(kid.clone(), "sender-device".into());
            sender.keys.insert(kid.clone(), KeyInfo { kid: kid.clone(), sibkey: true, status: KeyStatus::Active,
                parent: None, delegated_ctime: 0, revoked_at: None });
            let mut attachment = Attachment::default();
            attachment.object.path = "offline-encrypted-asset".into();
            attachment.object.endpoint = "https://s3.amazonaws.com".into();
            attachment.object.bucket = "offline-bucket".into();
            attachment.uploaded = true;
            let item = Item {
                id: 1, ctime: 150_000, explode: None, sender: None, cached_edit: None,
                msg: Ok(chat::Message { id: 1, ctime: 150_000, sender_uid: uid.clone(),
                    sender_device: "sender-device".into(), typ: chat::MT_ATTACHMENT, sender_name: "sender".into(),
                    device_name: "old device".into(), revoked_later: false, past_incarnation: false,
                    sender_eldest_seqno: 1, body: chat::Body::Attachment(Box::new(attachment.clone())),
                    header_hash: [1; 32], body_hash: None, prev: Vec::new(), outbox_id: Vec::new(), bot_uid: None }),
            };
            let team_id = hex::decode("01010101010101010101010101010124").unwrap();
            let conv = Conversation { id: vec![1; 32], tlfid: team_id.clone(), topic_type: 0, topic_id: vec![2; 16],
                members_type: chat::MEMBERS_TEAM, visibility: 0, status: 0, member_status: 0, read_msgid: 0,
                max_msgid: 1, mtime: 150_000, summaries: Vec::new(), reset_uids: Vec::new(), finalized_by: None,
                supersedes: Vec::new(), superseded_by: Vec::new(), notifications: Default::default(),
                retention: Default::default(), expunge_upto: 0 };
            let mut team = Team::default();
            team.id = hex::encode(&team_id);
            team.name = "offline-team".into();
            let teams = Cache::new();
            let team_key = team.id.clone();
            teams.put(&team_key, Arc::new(team));
            let o = Online {
                api: Api::for_test("http://127.0.0.1:9/".into()), device_id: "11".repeat(16), keys: DeviceKeys::generate(),
                merkle: Arc::new(Merkle::new(None)), me: Mutex::new(Arc::new(Me { user: User { uid: "bb".repeat(16), ..Default::default() }, puks: PukRing::default() })),
                me_refreshed: Default::default(), store, conn: ChatConn::disconnected_for_test(), users: Cache::new(), teams,
                convs: Default::default(), send_lifetimes: Default::default(), pending_sends: Default::default(), subteam_ids: Default::default(),
                auditor: Default::default(), rotations: Default::default(), tlf_teams: Default::default(),
                index: Default::default(), loaded: Default::default(), prefetch: Default::default(),
                unread: Default::default(), unread_total: Default::default(), team_locks: Default::default(), bot_commands: Default::default(),
                teambot_keys: Default::default(), events: broadcast::channel(16).0, closed: watch::channel(false).0,
                paper_only: false, ephemeral: Default::default(), ident: Default::default(), reloads: Default::default(),
            };
            o.loaded.lock().unwrap().insert(conv.id.clone(), Loaded {
                items: BTreeMap::from([(1, item)]), users: HashMap::from([(uid, sender.clone())]), window: Some(1..=1),
            });
            assert!(o.user_loaded(&sender, true));
            Self { dir, online: Some(o), conv, sender, kid, attachment }
        }

        fn online(&self) -> &Online { self.online.as_ref().unwrap() }

        fn revoked(&self, at: i64) -> User {
            let mut newer = self.sender.clone();
            newer.tail = Some((2, [2; 32]));
            let key = newer.keys.get_mut(&self.kid).unwrap();
            key.status = KeyStatus::Revoked;
            key.revoked_at = Some((2, at));
            newer
        }

        fn resolve(&self) -> Result<Attachment> {
            // The runtime is entered, never driven. Every case must finish in one poll:
            // no socket, API call, spawned connection or blocking worker can run.
            self.online().attachment(&self.conv, 1).now_or_never()
                .expect("a warmed attachment check must not perform asynchronous I/O")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(self.online.take());
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn loaded_attachment_checks_known_revocation_before_a_queued_thread_retry() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _entered = runtime.enter();
        for (revoked_at, valid) in [(100, false), (200, true)] {
            let f = Fixture::new();
            assert!(f.online().user_loaded(&f.revoked(revoked_at), true));
            let resolved = f.resolve();
            assert_eq!(resolved.is_ok(), valid);
            if valid { assert_eq!(resolved.unwrap(), f.attachment); }
        }
    }

    #[test]
    fn an_invalidated_cache_and_failed_refresh_cannot_forget_a_known_revocation() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _entered = runtime.enter();
        let f = Fixture::new();
        let o = f.online();
        assert!(o.user_loaded(&f.revoked(100), true));
        o.users.invalidate(&f.sender.uid);
        let failed = o.users.get(&f.sender.uid, || async { Err(client_err("offline refresh failed")) })
            .now_or_never().unwrap();
        assert!(failed.is_err());
        assert!(o.users.peek(&f.sender.uid).is_none());
        assert!(!o.user_loaded(&f.sender, true), "an older successful load cannot replace the accepted snapshot");
        assert!(f.resolve().is_err(), "latest verified authorization survives both load-cache operations");
        o.close();
        assert!(!o.user_loaded(&f.revoked(200), true), "a late load cannot repopulate a closed session");
        o.with_latest_users(&BTreeSet::from([f.sender.uid.clone()]), &mut HashMap::new(), |users| {
            assert!(users.is_empty(), "closing releases the retained snapshots");
        });
    }

    #[test]
    fn a_derived_attachment_requires_its_actual_verified_author_edit() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _entered = runtime.enter();
        for case in ["valid", "missing", "rejected", "revoked", "wrong author", "wrong target"] {
            let f = Fixture::new();
            {
                let mut all = f.online().loaded.lock().unwrap();
                let l = all.get_mut(&f.conv.id).unwrap();
                let target = l.items.get_mut(&1).unwrap();
                target.cached_edit = Some(2);
                let mut edit = target.clone();
                edit.id = 2;
                edit.ctime = 180_000;
                edit.cached_edit = None;
                let m = edit.msg.as_mut().unwrap();
                m.id = 2;
                m.ctime = 180_000;
                m.typ = chat::MT_EDIT;
                m.body = chat::Body::Edit { target: if case == "wrong target" { 3 } else { 1 }, body: "derived title".into() };
                if case == "wrong author" {
                    m.sender_uid = "cc".repeat(16);
                    let mut other = f.sender.clone();
                    other.uid = m.sender_uid.clone();
                    l.users.insert(other.uid.clone(), other);
                }
                if case == "rejected" { edit.msg = Err("the applied edit failed verification".into()); }
                if case != "missing" { l.items.insert(2, edit); }
            }
            // Original sent at 150s remains valid; its derived edit at 180s does not.
            if case == "revoked" { assert!(f.online().user_loaded(&f.revoked(160), true)); }
            assert_eq!(f.resolve().is_ok(), case == "valid", "{case}");
        }
    }

    #[tokio::test]
    async fn rejection_after_output_preparation_preserves_existing_files_and_removes_its_own() {
        for mode in [SaveMode::Replace, SaveMode::Unique, SaveMode::New] {
            let f = Fixture::new();
            let existing = f.dir.join("existing.txt");
            std::fs::write(&existing, b"existing plaintext must survive").unwrap();
            let before = || std::fs::read_dir(&f.dir).unwrap().map(|e| e.unwrap().path()).collect::<BTreeSet<_>>();
            let untouched = before();
            let dest = if matches!(mode, SaveMode::New) { f.dir.join("new.txt") } else { existing.clone() };
            let out = OutputFile::create(&dest, mode).await.unwrap();
            // A new publication while prerequisites were prepared must be checked before
            // asset fetch. The loaded thread still holds the old, verified attachment.
            assert!(f.online().user_loaded(&f.revoked(100), true));
            assert!(f.resolve().is_err());
            drop(out);
            assert_eq!(std::fs::read(&existing).unwrap(), b"existing plaintext must survive");
            assert_eq!(before(), untouched, "an uncommitted output is removed on rejection");
        }
    }
}
