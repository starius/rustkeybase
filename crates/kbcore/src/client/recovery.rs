//! Admission is synchronous so a forced GUI lock can checkpoint before wiping its model.
//! Only one writer and the newest pending snapshot are retained; close fences that worker.

use super::*;
use crate::recovery::{Snapshot, Stored};

#[derive(Default)]
struct Queue {
    next: u64,
    pending: Option<(u64, Stored)>,
    running: bool,
    policy_scrub: bool,
    policy_purge: std::collections::BTreeSet<String>,
    cleared: std::collections::BTreeSet<(String, [u8; 16])>,
    exploding_chats: std::collections::BTreeSet<String>,
}

#[derive(Clone, Default)]
struct Progress { saved: u64, failed: u64 }

pub(super) struct Runtime {
    queue: Mutex<Queue>,
    progress: watch::Sender<Progress>,
    pub(super) fence: Arc<tokio::sync::RwLock<()>>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self { queue: Default::default(), progress: watch::channel(Progress::default()).0, fence: Default::default() }
    }
}

impl Store {
    fn scrub_recovery(&self, snapshot: &mut Snapshot) {
        let mut queue = self.recovery.queue.lock().unwrap();
        for (conv, work) in &mut snapshot.conversations {
            let forced = queue.exploding_chats.contains(conv) || queue.policy_purge.contains(conv);
            if forced {
                work.cleared_exploding_work |= !work.draft.text.expose().is_empty()
                    || work.stash.as_ref().is_some_and(|s| !s.text.expose().is_empty())
                    || !work.edits.is_empty() || work.attachment.is_some() || !work.uploads.is_empty();
                work.draft = Default::default();
                work.stash = None;
                work.edits.clear();
                work.attachment = None;
                work.uploads.clear();
            }
            for outgoing in &mut work.outgoing {
                if forced || outgoing.cleared || queue.cleared.contains(&(conv.clone(), outgoing.id)) {
                    queue.cleared.insert((conv.clone(), outgoing.id));
                    outgoing.text = Default::default();
                    outgoing.reply_to = None;
                    outgoing.rejected = false;
                    outgoing.reply_unavailable = false;
                    outgoing.cleared = true;
                }
            }
        }
    }

    fn spawn_recovery_worker(self: &Arc<Self>, fence: tokio::sync::OwnedRwLockReadGuard<()>) {
        let store = self.clone();
        tokio::spawn(async move {
            let _fence = fence;
            loop {
                let (next, policy_scrub, purged) = {
                    let mut queue = store.recovery.queue.lock().unwrap();
                    let next = queue.pending.take();
                    let policy_scrub = std::mem::take(&mut queue.policy_scrub);
                    if next.is_none() && !policy_scrub { queue.running = false; }
                    (next, policy_scrub, queue.policy_purge.clone())
                };
                if next.is_none() && !policy_scrub { break; }
                let revision = next.as_ref().map(|(revision, _)| *revision);
                let scrub = store.clone();
                let result = store.update_closing(move |d| {
                    let mut next = match next {
                        Some((_, next)) => next,
                        None => d.recovery.clone(),
                    };
                    // Account identity may have changed during provisioning.
                    if d.uid != next.uid || d.device_id != next.device_id {
                        if revision.is_none() { return Ok(false); }
                        return Err(locked());
                    }
                    scrub.scrub_recovery(&mut next.snapshot);
                    let changed = d.recovery != next;
                    d.recovery = next;
                    Ok(changed)
                }).await;
                match result {
                    Ok(()) => {
                        let mut queue = store.recovery.queue.lock().unwrap();
                        for chat in purged { queue.policy_purge.remove(&chat); }
                        drop(queue);
                        if let Some(revision) = revision { store.recovery.progress.send_modify(|p| p.saved = revision); }
                    },
                    Err(error) => {
                        // Never log a snapshot or text, including through Debug.
                        crate::log::failed(module_path!(), "saving encrypted unsent work", &error);
                        if let Some(shared) = store.owner.get().and_then(std::sync::Weak::upgrade) {
                            shared.recovery_failed.store(true, SeqCst);
                        }
                        let mut queue = store.recovery.queue.lock().unwrap();
                        let failed = queue.next;
                        queue.pending = None;
                        queue.running = false;
                        store.recovery.progress.send_modify(|p| p.failed = p.failed.max(failed));
                        break;
                    }
                }
            }
        });
    }

    fn checkpoint_recovery(self: &Arc<Self>, mut snapshot: Snapshot) -> Result<impl Future<Output = Result<()>> + Send + 'static + use<>> {
        // Acquired before checking closed: close sets cancellation first, then takes
        // this fence exclusively, so no admitted plaintext worker can outlive it.
        let fence = self.recovery.fence.clone().try_read_owned().map_err(|_| locked())?;
        if self.closed() || self.write_failed.load(SeqCst) { return Err(self.closed_error()); }
        // Admission under a known/latched exploding policy must never retain
        // plaintext that a later relaxation could accidentally resurrect.
        self.scrub_recovery(&mut snapshot);
        let (uid, device_id) = self.read(|d| (d.uid.clone(), d.device_id.clone()));
        if uid.is_empty() || device_id.is_empty() { return Err(client_err("no account for unsent work")); }
        let mut progress = self.recovery.progress.subscribe();
        let mut queue = self.recovery.queue.lock().unwrap();
        queue.next = queue.next.checked_add(1).ok_or_else(|| client_err("unsent checkpoint sequence exhausted"))?;
        let revision = queue.next;
        queue.pending = Some((revision, Stored { uid, device_id, snapshot }));
        if !queue.running {
            queue.running = true;
            self.spawn_recovery_worker(fence);
        }
        drop(queue);
        Ok(async move {
            loop {
                let current = progress.borrow_and_update().clone();
                if current.failed >= revision { return Err(client_err("could not save encrypted unsent work")); }
                if current.saved >= revision { return Ok(()); }
                progress.changed().await.map_err(client_err)?;
            }
        })
    }
}

impl Client {
    /// Sticky across lock/unlock in this process, until the user sees the warning.
    /// Successful later writes do not disguise an earlier failed checkpoint.
    pub fn recovery_write_failed(&self) -> bool { self.shared.recovery_failed.load(SeqCst) }
    pub fn acknowledge_recovery_failure(&self) { self.shared.recovery_failed.store(false, SeqCst); }
    /// Queue the newest account snapshot immediately, even if its completion future
    /// is never polled. Core lock drains admitted writes before releasing vault keys.
    /// No session initialization, network, or optional history-cache access occurs.
    pub fn checkpoint_recovery(&self, snapshot: Snapshot) -> impl Future<Output = Result<()>> + Send + 'static {
        let store = self.shared.lifecycle.lock().unwrap().recovery_store();
        let admitted = store.ok_or_else(locked).and_then(|store| store.checkpoint_recovery(snapshot));
        async move { admitted?.await }
    }

    pub fn recovered_work(&self) -> Result<Snapshot> {
        let store = self.shared.lifecycle.lock().unwrap().recovery_store().ok_or_else(locked)?;
        if store.closed() { return Err(store.closed_error()); }
        Ok(store.read(|d| {
                if d.recovery.uid == d.uid && d.recovery.device_id == d.device_id {
                    d.recovery.snapshot.clone()
                } else { Snapshot::default() }
        }))
    }
}

impl Online {
    /// Once the send's fresh verified policy says it is exploding, remove any
    /// persisted copy before it can be posted. Queued old GUI snapshots are
    /// scrubbed under the same writer, so they cannot restore that plaintext.
    pub(super) async fn clear_recovery_outgoing(&self, conv: &[u8], id: &[u8]) -> Result<()> {
        let id = <[u8; 16]>::try_from(id).map_err(client_err)?;
        let conv = hex::encode(conv);
        {
            let mut queue = self.store.recovery.queue.lock().unwrap();
            queue.cleared.insert((conv, id));
        }
        let store = self.store.clone();
        self.store.update(move |d| {
            let old = d.recovery.snapshot.clone();
            store.scrub_recovery(&mut d.recovery.snapshot);
            Ok(d.recovery.snapshot != old)
        }).await
    }

    /// A later verified policy can stop treating new work in this chat as
    /// exploding. Individual attempted sends keep their own cleared IDs.
    pub(super) fn recovery_retention_policy(&self, conv: &crate::chat::Conversation) {
        let Ok(fence) = self.store.recovery.fence.clone().try_read_owned() else { return; };
        if self.store.closed() { return; }
        let id = hex::encode(&conv.id);
        let mut queue = self.store.recovery.queue.lock().unwrap();
        if conv.forced_lifetime().is_some() {
            if !queue.exploding_chats.insert(id.clone()) { return; }
            // Tightening that was already observed must purge admitted work at
            // least once, even if a later policy relaxation wins the writer race.
            queue.policy_purge.insert(id);
            // Wake the same fenced writer even with no GUI edit/checkpoint. It
            // scrubs the committed state after any older in-progress write.
            queue.policy_scrub = true;
            if !queue.running {
                queue.running = true;
                self.store.spawn_recovery_worker(fence);
            }
        } else { queue.exploding_chats.remove(&id); }
    }
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod tests;
