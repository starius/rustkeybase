//! Attachments on the client façade: previews, downloads to a chosen file, uploads.

use super::*;
use crate::attachments::{self as att, Attachment};
use std::path::Path;

/// Removes a partially written download unless disarmed (also when the download future is
/// dropped, i.e. cancelled).
struct PartialFile<'a> {
    path: &'a Path,
    keep: bool,
}

impl Drop for PartialFile<'_> {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

impl Online {
    /// The verified attachment of message `msg`: the signed body, or for legacy two-phase
    /// uploads the ATTACHMENTUPLOADED by the same sender that superseded it.
    async fn attachment(&self, conv: &Conversation, msg: u64) -> Result<Attachment> {
        let rpc = self.rpc().await?;
        let boxed = chat::get_messages(&rpc, &conv.id, &[msg]).await?;
        let b = boxed
            .into_iter()
            .find(|b| msg_id(b) == Some(msg))
            .ok_or_else(|| client_err("message not found"))?;
        let superseded_by = crate::msgpack::get(&b, "serverHeader")
            .and_then(|h| crate::msgpack::get(h, "supersededBy"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let u = self.unbox(conv, std::slice::from_ref(&b)).await?;
        let m = u
            .items
            .into_iter()
            .next()
            .ok_or_else(|| client_err("message not found"))?
            .msg
            .map_err(client_err)?;
        let Body::Attachment(a) = m.body else {
            return Err(client_err("not an attachment"));
        };
        if !a.object.path.is_empty() || superseded_by <= msg {
            return Ok(*a);
        }
        let later = chat::get_messages(&rpc, &conv.id, &[superseded_by]).await?;
        let u = self.unbox(conv, &later).await?;
        for it in u.items {
            if let Ok(up) = it.msg
                && up.sender_uid == m.sender_uid
                && let Body::AttachmentUploaded { target, attachment } = up.body
                && target == msg
            {
                let mut a = *attachment;
                a.uploaded = true;
                return Ok(a);
            }
        }
        Ok(*a)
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
        progress: att::Progress<'_>,
    ) -> Result<u64> {
        let conv = self.conversation(conv_id).await?;
        let a = self.attachment(&conv, msg).await?;
        let rpc = self.rpc().await?;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(dest).await?;
        let mut guard = PartialFile {
            path: dest,
            keep: false,
        };
        let n = att::download_asset(&rpc, &conv.id, &a.object, &mut file, progress).await?;
        file.sync_all().await?;
        guard.keep = true;
        Ok(n)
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
        let conv = self.conversation(conv_id).await?;
        // Fails early for conversations we cannot post to.
        self.conv_team(&conv, 0).await?;
        let body = att::upload_file(
            &self.rpc().await?,
            &conv.id,
            outbox_id,
            path,
            title,
            progress,
        )
        .await?;
        let draft = chat::Draft::attachment(body);
        // As for texts: on a server rejection reload the team and retry once (same outbox id).
        match self.post_shown(conv_id, outbox_id, draft.clone()).await {
            Err(Error::Api { .. }) => {
                let conv = self.refresh_conversation(conv_id).await?;
                self.teams.invalidate(&hex::encode(&conv.tlfid));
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
        let item = self.post(&conv, &u, outbox_id, draft).await?;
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

    /// Download, verify and decrypt attachment `msg` into `dest` (created with mode 0600, or
    /// truncated). Nothing else touches the disk; on any failure, or if the returned future is
    /// dropped, the partial file is removed. `progress(done, total)` counts ciphertext bytes.
    pub async fn download_attachment(
        &self,
        conv: &str,
        msg: u64,
        dest: &Path,
        progress: att::Progress<'_>,
    ) -> Result<u64> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(o.download(&id, msg, dest, progress)).await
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
