//! Attachments on the client façade: previews, downloads to a chosen file, uploads.

use super::*;
use crate::attachments::{self as att, Attachment};
use std::path::{Path, PathBuf};

/// Where a download goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveMode {
    /// Replace the file at the path (the user chose it, e.g. in a save dialog). An existing
    /// file is kept until the download has fully succeeded.
    Replace,
    /// Never overwrite: use the path, or `name (n).ext` next to it, reserved atomically.
    Unique,
}

/// A file this download created. Removed on drop unless kept, and only if it is still the
/// file we created (same inode on unix).
struct Owned {
    path: PathBuf,
    #[cfg(unix)]
    id: (u64, u64),
    keep: bool,
}

impl Owned {
    async fn create(path: PathBuf) -> std::io::Result<(Owned, tokio::fs::File)> {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts.open(&path).await?;
        #[cfg(unix)]
        let id = {
            use std::os::unix::fs::MetadataExt;
            let m = file.metadata().await?;
            (m.dev(), m.ino())
        };
        Ok((
            Owned {
                path,
                #[cfg(unix)]
                id,
                keep: false,
            },
            file,
        ))
    }

    fn ours(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.id)
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.keep && self.ours() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// `stem (n).ext` for `n > 0`.
fn numbered(name: &str, n: u32) -> String {
    if n == 0 {
        return name.to_string();
    }
    let p = Path::new(name);
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    match p.extension() {
        Some(e) => format!("{stem} ({n}).{}", e.to_string_lossy()),
        None => format!("{stem} ({n})"),
    }
}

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
        chat::resolve_attachment(&items, msg)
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
        let name = dest
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| client_err("the destination has no file name"))?;
        let dir = match dest.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        // Reserve the final name first (never overwriting), unless replacing was asked for.
        let mut placeholder = None;
        let target = match mode {
            SaveMode::Replace => dest.to_path_buf(),
            SaveMode::Unique => {
                let mut n = 0;
                loop {
                    let p = dir.join(numbered(&name, n));
                    match Owned::create(p).await {
                        Ok((o, _)) => {
                            let p = o.path.clone();
                            placeholder = Some(o);
                            break p;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 10_000 => {
                            n += 1
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        };
        // Write into our own temporary sibling; it replaces the target only once verified.
        let tag = hex::encode(crate::crypto::random_bytes::<6>());
        let (mut temp, mut file) = Owned::create(dir.join(format!(".{name}.{tag}.part"))).await?;
        let n = att::download_asset(&rpc, &conv.id, &a.object, &mut file, progress).await?;
        file.sync_all().await?;
        drop(file);
        if placeholder.as_ref().is_some_and(|p| !p.ours()) {
            return Err(client_err(
                "the destination file was replaced during the download",
            ));
        }
        tokio::fs::rename(&temp.path, &target).await?;
        temp.keep = true;
        if let Some(p) = &mut placeholder {
            p.keep = true;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbered_names() {
        assert_eq!(numbered("a.txt", 0), "a.txt");
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("README", 1), "README (1)");
    }

    #[tokio::test]
    async fn only_owned_files_are_cleaned_up() {
        let dir = std::env::temp_dir().join(format!(
            "kb-owned-{}",
            hex::encode(crate::crypto::random_bytes::<6>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.bin");
        // Reserving fails on an existing file (never overwritten).
        std::fs::write(&p, b"theirs").unwrap();
        assert!(Owned::create(p.clone()).await.is_err());
        std::fs::remove_file(&p).unwrap();
        // Ours is removed on drop...
        let (o, _) = Owned::create(p.clone()).await.unwrap();
        drop(o);
        assert!(!p.exists());
        // ...but not once something else replaced it.
        let (o, _) = Owned::create(p.clone()).await.unwrap();
        let other = dir.join("other");
        std::fs::write(&other, b"theirs").unwrap();
        std::fs::rename(&other, &p).unwrap();
        drop(o);
        assert_eq!(std::fs::read(&p).unwrap(), b"theirs");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
