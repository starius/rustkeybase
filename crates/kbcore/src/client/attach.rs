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
        for uid in items
            .iter()
            .filter_map(|i| i.msg.as_ref().ok())
            .map(|m| m.sender_uid.clone())
            .collect::<BTreeSet<_>>()
        {
            if !users.contains_key(&uid)
                && let Ok(u) = self.user(&uid).await
            {
                users.insert(uid, u);
            }
        }
        let team = self.conv_team(conv, 0).await?;
        chat::resolve_attachment(&items, msg, Some(&team))
    }

    async fn preview(&self, conv_id: &[u8], msg: u64) -> Result<Zeroizing<Vec<u8>>> {
        let conv = self.conversation(conv_id).await?;
        let a = self.attachment(&conv, msg).await?;
        let p = a.preview_asset().ok_or_else(|| client_err("no preview"))?;
        att::fetch_preview(&self.rpc().await?, &conv.id, p).await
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
        let a = self.attachment(&conv, msg).await?;
        let rpc = self.rpc().await?;
        let mut out = OutputFile::create(dest, mode).await?;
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
        o.guard(o.upload(&id, &outbox_id, path, title, progress))
            .await
    }
}
