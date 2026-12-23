//! Account-scoped unsent work. History-cache opt-out does not discard user-created work.

use super::*;
use kbcore::{recovery as saved, vault::SecretString};
use std::collections::{BTreeSet, HashMap};

#[derive(Default)]
pub(super) struct State {
    pub(super) ready: bool,
    last: Option<RecoverySnapshot>,
    pub(super) notices: BTreeSet<ConvId>,
    pub(super) edits: HashMap<(ConvId, MsgId), SecretString>,
    pub(super) exploding_edits: BTreeSet<(ConvId, MsgId)>,
    labels: HashMap<ConvId, SecretString>,
    unavailable_open: bool,
    pub(super) edit_sources: HashMap<(ConvId, MsgId), SecretString>,
}

fn compose(value: Option<Compose>) -> Option<saved::Compose> {
    value.map(|c| match c { Compose::Reply(id) => saved::Compose::Reply(id), Compose::Edit(id) => saved::Compose::Edit(id) })
}
fn restored(value: Option<saved::Compose>) -> Option<Compose> {
    value.map(|c| match c { saved::Compose::Reply(id) => Compose::Reply(id), saved::Compose::Edit(id) => Compose::Edit(id) })
}

impl App {
    pub(crate) fn has_cleared_recovery(&self, conv: &ConvId) -> bool { self.unsent.notices.contains(conv) }
    fn saved_draft(&self, conv: &ConvId, text: String, intent: Option<Compose>) -> (saved::Draft, bool) {
        if text.trim().is_empty() { return (saved::Draft::default(), false); }
        // Opening Edit alone is not user-authored work or permission to cache
        // received history when the optional history cache is disabled.
        if let Some(Compose::Edit(target)) = intent
            && self.unsent.edit_sources.get(&(conv.clone(), target)).is_some_and(|original| original.expose().trim_end_matches('\n') == text.trim_end_matches('\n')) {
            return (saved::Draft::default(), false);
        }
        let exploding = match intent {
            Some(Compose::Edit(target)) => self.edit_deadline(conv, target).is_some(),
            _ => self.composer_lifetime(conv).is_some(),
        };
        if exploding { (saved::Draft::default(), true) }
        else { (saved::Draft { text: SecretString::new(text), compose: compose(intent) }, false) }
    }

    pub(super) fn recovery_snapshot(&self) -> RecoverySnapshot {
        let mut snapshot = RecoverySnapshot::default();
        for (conv, draft) in &self.drafts {
            let (draft, cleared) = self.saved_draft(conv, draft.text(), self.compose.get(conv).copied());
            let entry = snapshot.conversations.entry(conv.0.clone()).or_default();
            entry.draft = draft;
            entry.cleared_exploding_work |= cleared;
        }
        for (conv, (text, intent)) in &self.stash {
            let (draft, cleared) = self.saved_draft(conv, text.clone(), *intent);
            let entry = snapshot.conversations.entry(conv.0.clone()).or_default();
            if !draft.text.expose().trim().is_empty() { entry.stash = Some(draft); }
            entry.cleared_exploding_work |= cleared;
        }
        for (conv, edits) in &self.failed_edit {
            for (target, text) in edits {
                let entry = snapshot.conversations.entry(conv.0.clone()).or_default();
                if self.edit_deadline(conv, *target).is_some() { entry.cleared_exploding_work = true; }
                else { entry.edits.push(saved::Edit { target: *target, text: SecretString::new(text.clone()) }); }
            }
        }
        for ((conv, target), text) in &self.unsent.edits {
            snapshot.conversations.entry(conv.0.clone()).or_default().edits.push(saved::Edit { target: *target, text: text.clone() });
        }
        for (conv, _) in &self.unsent.exploding_edits {
            snapshot.conversations.entry(conv.0.clone()).or_default().cleared_exploding_work = true;
        }
        for (conv, rows) in &self.outboxes {
            let entry = snapshot.conversations.entry(conv.0.clone()).or_default();
            for row in rows {
                let cleared = row.plaintext_expires();
                entry.outgoing.push(saved::Outgoing {
                    id: row.id.0, text: SecretString::new(if cleared { String::new() } else { row.text.clone() }),
                    reply_to: (!cleared).then_some(row.reply_to).flatten(),
                    rejected: !cleared && row.rejected, reply_unavailable: !cleared && row.reply_unavailable,
                    cleared,
                });
            }
        }
        for conv in &self.unsent.notices {
            snapshot.conversations.entry(conv.0.clone()).or_default().cleared_exploding_work = true;
        }
        // A visible dialog takes precedence over its suspended copy, if any.
        for dialog in self.files.drafts.values().chain(self.files.dialog.iter()) {
            if self.conversation_summary(&dialog.conv).and_then(ConvSummary::forced_lifetime).is_some() {
                snapshot.conversations.entry(dialog.conv.0.clone()).or_default().cleared_exploding_work = true;
                continue;
            }
            snapshot.conversations.entry(dialog.conv.0.clone()).or_default().attachment = Some(saved::Attachment {
                files: dialog.files.iter().map(|(p, t)| (p.clone(), SecretString::new(t.clone()))).collect(),
                index: dialog.index, path: SecretString::new(dialog.path.clone()),
                versions: dialog.versions.iter().map(|(p, v)| (p.clone(), *v)).collect(),
            });
        }
        for (conv, uploads) in &self.files.uploads {
            if self.conversation_summary(conv).and_then(ConvSummary::forced_lifetime).is_some() {
                if !uploads.is_empty() { snapshot.conversations.entry(conv.0.clone()).or_default().cleared_exploding_work = true; }
                continue;
            }
            snapshot.conversations.entry(conv.0.clone()).or_default().uploads = uploads.iter().map(|u| saved::Upload {
                id: u.id.0, path: u.path.clone(), title: SecretString::new(u.title.clone()), version: u.version,
            }).collect();
        }
        snapshot.conversations.retain(|_, entry| entry != &saved::Conversation::default());
        for (name, entry) in &mut snapshot.conversations {
            let conv = ConvId(name.clone());
            entry.label = self.conversation_summary(&conv).map(|c| SecretString::new(match &c.channel {
                Some(channel) => format!("{}#{channel}", c.name), None => c.name.clone(),
            })).or_else(|| self.unsent.labels.get(&conv).cloned())
                .or_else(|| self.unsent.last.as_ref()?.conversations.get(name).map(|w| w.label.clone())).unwrap_or_default();
        }
        snapshot
    }

    /// Admission is eager and session-bound, even when the returned completion
    /// task is dropped by forced locking. Network sends await this exact ticket.
    pub(super) fn checkpoint_unsent(&mut self) -> BoxFuture<()> {
        if !self.unsent.ready || self.session.is_none() {
            return Box::pin(async { Err(BackendError("Unsent work is not loaded; lock and unlock before sending.".into())) });
        }
        let snapshot = self.recovery_snapshot();
        self.unsent.last = Some(snapshot.clone());
        self.backend.checkpoint_recovery(snapshot)
    }

    pub(super) fn checkpoint_unsent_if_changed(&mut self) -> Task<Msg> {
        if !self.unsent.ready || self.session.is_none() || self.secret_clip.closing { return Task::none(); }
        let snapshot = self.recovery_snapshot();
        if self.unsent.last.as_ref() == Some(&snapshot) { return Task::none(); }
        self.unsent.last = Some(snapshot.clone());
        self.spawn(self.backend.checkpoint_recovery(snapshot), Data::RecoverySaved)
    }

    pub(super) fn restore_unsent(&mut self) {
        self.unsent = State::default();
        let snapshot = match self.backend.recovered_work() {
            Ok(snapshot) => snapshot,
            Err(_) => {
                self.banner = Some("Couldn't load encrypted unsent work. Lock and unlock before sending.".into());
                return;
            }
        };
        let any = !snapshot.conversations.is_empty();
        for (name, work) in &snapshot.conversations {
            let conv = ConvId(name.clone());
            self.unsent.labels.insert(conv.clone(), work.label.clone());
            if !work.draft.text.expose().trim().is_empty() {
                if self.drafts.get(&conv).is_none_or(|d| d.is_empty()) && !self.compose.contains_key(&conv) {
                    self.set_draft(&conv, work.draft.text.expose());
                    if let Some(intent) = restored(work.draft.compose) { self.compose.insert(conv.clone(), intent); }
                } else { self.restore_extra_draft(&conv, &work.draft); }
            }
            if let Some(stash) = &work.stash {
                // A filtered exploding edit can leave only its ordinary stashed
                // draft. Make that work visible instead of stranding it in stash.
                if !matches!(self.compose.get(&conv), Some(Compose::Edit(_)))
                    && self.drafts.get(&conv).is_none_or(|d| d.is_empty()) {
                    self.set_draft(&conv, stash.text.expose());
                    if let Some(intent) = restored(stash.compose) { self.compose.insert(conv.clone(), intent); }
                } else if self.stash.contains_key(&conv) { self.restore_extra_draft(&conv, stash); }
                else { self.stash.insert(conv.clone(), (stash.text.expose().to_string(), restored(stash.compose))); }
            }
            for edit in &work.edits {
                self.failed_edit.entry(conv.clone()).or_default().push_back((edit.target, edit.text.expose().to_string()));
            }
            if !matches!(self.compose.get(&conv), Some(Compose::Edit(_)))
                && let Some((target, text)) = self.failed_edit.get_mut(&conv).and_then(|q| q.pop_front()) {
                self.enter_edit(&conv, target, &text);
            }
            for row in &work.outgoing {
                if self.outboxes.get(&conv).is_some_and(|rows| rows.iter().any(|o| o.id.0 == row.id)) { continue; }
                let serial = self.req();
                let mut outgoing = Outgoing::new(OutboxId(row.id), row.text.expose().to_string(), row.reply_to, None, serial);
                outgoing.resumed = true;
                outgoing.rejected = row.rejected;
                outgoing.reply_unavailable = row.reply_unavailable;
                outgoing.expired = row.cleared;
                outgoing.error = Some(if row.cleared {
                    "Exploding message not confirmed sent. Its local copy was cleared on lock or restart."
                } else if row.rejected {
                    "This unsent message was restored. Review its text before sending."
                } else {
                    "Delivery was not confirmed before lock or exit. Check chat history, then Retry or Discard."
                }.into());
                self.outboxes.entry(conv.clone()).or_default().push(outgoing);
            }
            if work.cleared_exploding_work { self.unsent.notices.insert(conv.clone()); }
            if let Some(saved) = &work.attachment {
                let epoch = self.req();
                let mut dialog = attach::Dialog::new(conv.clone(), epoch);
                dialog.files = saved.files.iter().map(|(p, t)| (p.clone(), t.expose().to_string())).collect();
                dialog.index = saved.index.min(dialog.files.len().saturating_sub(1));
                dialog.path = saved.path.expose().to_string();
                dialog.versions = saved.versions.iter().map(|(p, v)| (p.clone(), *v)).collect();
                dialog.error = Some("Unsent attachment selection restored. Review the files before sending.".into());
                self.files.drafts.entry(conv.clone()).or_insert(dialog);
            }
            for upload in &work.uploads {
                if self.files.uploads.get(&conv).is_some_and(|rows| rows.iter().any(|u| u.id.0 == upload.id)) { continue; }
                self.files.uploads.entry(conv.clone()).or_default().push(attach::Upload::recovered(upload));
            }
        }
        self.unsent.ready = true;
        self.unsent.last = Some(self.recovery_snapshot());
        if any { self.banner = Some("Unsent work restored. Unconfirmed messages require review and an explicit Retry.".into()); }
    }

    fn restore_extra_draft(&mut self, conv: &ConvId, draft: &saved::Draft) {
        if let Some(saved::Compose::Edit(target)) = draft.compose {
            self.failed_edit.entry(conv.clone()).or_default().push_back((target, draft.text.expose().to_string()));
        } else {
            let serial = self.req();
            let reply = match draft.compose { Some(saved::Compose::Reply(id)) => Some(id), _ => None };
            let mut row = Outgoing::new(OutboxId::random(), draft.text.expose().to_string(), reply, None, serial);
            row.rejected = true;
            row.error = Some("Another unsent draft was restored. Restore or copy it after finishing the current draft.".into());
            self.outboxes.entry(conv.clone()).or_default().push(row);
        }
    }

    pub(crate) fn recovery_dialog_open(&self) -> bool { self.unsent.unavailable_open }

    pub(crate) fn unavailable_work(&self) -> Vec<(ConvId, String)> {
        self.recovery_snapshot().conversations.into_iter().filter_map(|(name, work)| {
            let conv = ConvId(name);
            self.recovery_unlisted(&conv).then(|| {
                let label = if work.label.expose().is_empty() { conv.0.clone() } else { work.label.expose().to_string() };
                (conv, label)
            })
        }).collect()
    }

    pub(super) fn recovery_unlisted(&self, conv: &ConvId) -> bool {
        !self.can_compose_in(conv) || self.conversation_summary(conv).is_none_or(|c| c.public || c.hidden)
    }

    pub(crate) fn unavailable_work_text(&self, conv: &ConvId) -> Option<String> {
        let snapshot = self.recovery_snapshot();
        let work = snapshot.conversations.get(&conv.0)?;
        let mut parts = Vec::new();
        for draft in std::iter::once(&work.draft).chain(work.stash.iter()) {
            if !draft.text.expose().is_empty() { parts.push(draft.text.expose().to_string()); }
        }
        parts.extend(work.edits.iter().map(|edit| edit.text.expose().to_string()));
        parts.extend(work.outgoing.iter().filter(|o| !o.cleared).map(|o| o.text.expose().to_string()));
        if let Some(attachment) = &work.attachment {
            parts.extend(attachment.files.iter().map(|(path, caption)| format!("{}\n{}", path.display(), caption.expose())));
            if !attachment.path.expose().is_empty() { parts.push(attachment.path.expose().to_string()); }
        }
        parts.extend(work.uploads.iter().map(|upload| format!("{}\n{}", upload.path.display(), upload.title.expose())));
        (!parts.is_empty()).then(|| parts.join("\n\n"))
    }

    pub(super) fn set_recovery_dialog(&mut self, open: bool) {
        if !open || self.is_signed_in() && !self.has_modal() { self.unsent.unavailable_open = open; }
    }

    pub(crate) fn can_discard_unavailable_work(&self, conv: &ConvId) -> bool {
        !self.outboxes.get(conv).is_some_and(|rows| rows.iter().any(Outgoing::delivery_pending))
            && !self.files.uploads.get(conv).is_some_and(|rows| rows.iter().any(attach::Upload::delivery_pending))
            && !self.unsent.edits.keys().any(|(chat, _)| chat == conv)
            && !self.unsent.exploding_edits.iter().any(|(chat, _)| chat == conv)
    }

    pub(super) fn discard_unavailable_work(&mut self, conv: &ConvId) {
        if !self.is_signed_in() || !self.recovery_dialog_open() || !self.recovery_unlisted(conv)
            || !self.can_discard_unavailable_work(conv) { return; }
        self.drafts.remove(conv);
        self.undo.remove(conv);
        self.compose.remove(conv);
        self.stash.remove(conv);
        self.failed_edit.remove(conv);
        self.unsent.edits.retain(|(chat, _), _| chat != conv);
        self.unsent.exploding_edits.retain(|(chat, _)| chat != conv);
        self.unsent.notices.remove(conv);
        self.outboxes.remove(conv);
        self.files.drafts.remove(conv);
        let uploads: Vec<_> = self.files.uploads.get(conv).into_iter().flatten().map(|u| u.id).collect();
        for id in uploads { self.acknowledge_upload(conv, id); }
    }

    pub(super) fn close_omitted_chats(&mut self, gone: impl Fn(&ConvId) -> bool) {
        if self.files.dialog.as_ref().is_some_and(|d| gone(&d.conv)) { self.suspend_attachment_dialog(); }
        let mut preserved = HashMap::new();
        for conv in self.files.drafts.keys().filter(|conv| gone(conv)).cloned().collect::<Vec<_>>() {
            if let Some(dialog) = self.files.drafts.remove(&conv) { preserved.insert(conv, dialog); }
        }
        self.close_left_chats(gone);
        self.files.drafts.extend(preserved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(backend: std::sync::Arc<crate::mock::MockBackend>, account: &str) -> (App, ConvId) {
        let (mut app, task) = App::new(Handle(backend));
        drop(task);
        drop(app.enter_main(Account { username: account.into() }));
        let conv = ConvId("c1".into());
        app.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        app.selected = Some(conv.clone());
        (app, conv)
    }

    fn message(id: MsgId, outbox_id: Option<OutboxId>, exploding: bool) -> ChatMessage {
        ChatMessage { id, sender: "alice".into(), sender_device: "synthetic".into(), outbox_id,
            ts: crate::view::now_ms(), body: Body::Text("original received text".into()), edited: false,
            verification: Verification::Verified, reactions: vec![], reply_to: None,
            explode: exploding.then(|| crate::view::now_ms() + 60_000), sender_is_bot: false, bot: None }
    }

    #[test]
    fn ordinary_work_survives_lock_without_autosending_and_is_account_isolated() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        let (mut original, conv) = app(backend.clone(), "alice");
        original.set_draft(&conv, "ordinary unsent draft");
        original.compose.insert(conv.clone(), Compose::Reply(7));
        original.failed_edit.entry(conv.clone()).or_default().push_back((8, "unconfirmed edit".into()));
        let id = OutboxId([7; 16]);
        original.outboxes.insert(conv.clone(), vec![Outgoing::new(id, "unconfirmed send".into(), Some(9), None, 1)]);
        drop(original.begin_global_lock());
        assert!(original.drafts.is_empty() && original.outboxes.is_empty() && original.unsent.last.is_none());
        let (mut restored, _) = app(backend.clone(), "alice");
        assert_eq!(restored.compose[&conv], Compose::Edit(8), "an outstanding edit must be visible, not stranded behind the ordinary draft");
        assert_eq!(restored.drafts[&conv].text().trim_end(), "unconfirmed edit");
        assert_eq!(restored.stash[&conv].0.trim_end(), "ordinary unsent draft");
        restored.end_edit(&conv);
        assert_eq!(restored.drafts[&conv].text().trim_end(), "ordinary unsent draft");
        assert_eq!(restored.compose[&conv], Compose::Reply(7));
        let row = &restored.outboxes[&conv][0];
        assert_eq!((row.id, row.text.as_str(), row.reply_to), (id, "unconfirmed send", Some(9)));
        assert!(row.resumed && !row.delivery_pending() && row.error.is_some());
        assert!(backend.send_requests().is_empty(), "recovery cannot post anything automatically");
        // A newly logged-in account using the same chat ID has independent storage.
        let other_backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        let (other, _) = app(other_backend, "bob");
        assert!(other.drafts.is_empty() && other.outboxes.is_empty());
        drop(restored.on_data(Data::Event(Event::NewMessage(conv.clone(), message(42, Some(id), false)))));
        assert!(restored.outboxes[&conv].is_empty(), "authenticated history reconciles the original outgoing ID");
        drop(restored.checkpoint_unsent());
        drop(restored.begin_global_lock());
        let (again, _) = app(backend, "alice");
        assert!(again.outboxes.get(&conv).is_none_or(Vec::is_empty), "a confirmed send cannot be resurrected by checkpoint ordering");
    }

    #[test]
    fn attachment_selection_captions_and_uncertain_uploads_restore_without_approving_changed_sources() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        let (mut original, conv) = app(backend.clone(), "alice");
        let dir = std::env::temp_dir().join(format!("recovery-files-{}", hex_for_test()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("synthetic.txt");
        std::fs::write(&path, b"synthetic attachment").unwrap();
        let version = FileVersion::from_metadata(&std::fs::metadata(&path).unwrap());
        drop(original.on_attach(AttachMsg::Dropped(path.clone())));
        drop(original.on_attach(AttachMsg::Caption("unsubmitted caption".into())));
        let upload_id = OutboxId([4; 16]);
        original.files.uploads.entry(conv.clone()).or_default().push(attach::Upload::recovered(&saved::Upload {
            id: upload_id.0, path: path.clone(), title: SecretString::new("unconfirmed upload caption".into()), version: Some(version),
        }));
        drop(original.begin_global_lock());
        assert!(original.files.dialog.is_none() && original.files.drafts.is_empty() && original.files.uploads.is_empty());
        let (mut restored, _) = app(backend, "alice");
        let dialog = &restored.files.drafts[&conv];
        assert_eq!(dialog.files, vec![(path.clone(), "unsubmitted caption".into())]);
        assert_eq!(dialog.versions[&path], version);
        let upload = &restored.files.uploads[&conv][0];
        assert_eq!((upload.id, upload.title.as_str(), upload.version), (upload_id, "unconfirmed upload caption", Some(version)));
        std::fs::write(&path, b"different bytes require a fresh selection").unwrap();
        drop(restored.resume_attachment_dialog());
        assert!(restored.files.dialog.as_ref().unwrap().error.as_deref().is_some_and(|e| e.starts_with("Nothing was sent:")));
        assert_eq!(restored.on_attach(AttachMsg::RetryUpload(conv.clone(), upload_id)).units(), 0);
        assert!(restored.files.uploads[&conv][0].error.as_deref().unwrap().contains("changed"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn hex_for_test() -> String {
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes).unwrap();
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn exploding_edit_restore_promotes_the_unrelated_ordinary_stash() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        let (mut original, conv) = app(backend.clone(), "alice");
        let mut thread = Thread::default();
        thread.msgs.data = Some(vec![message(42, None, true)]);
        original.threads.insert(conv.clone(), thread);
        original.set_draft(&conv, "ordinary draft to keep");
        original.compose.insert(conv.clone(), Compose::Reply(7));
        drop(original.update_inner(Msg::StartEdit(42)));
        original.set_draft(&conv, "changed exploding edit must not persist");
        drop(original.begin_global_lock());
        let stored = backend.recovered_work().unwrap();
        let work = &stored.conversations[&conv.0];
        assert!(work.draft.text.expose().is_empty() && work.edits.is_empty());
        assert!(work.cleared_exploding_work);
        let (restored, _) = app(backend, "alice");
        assert_eq!(restored.drafts[&conv].text().trim_end(), "ordinary draft to keep");
        assert_eq!(restored.compose[&conv], Compose::Reply(7));
        assert!(!restored.stash.contains_key(&conv));
        assert!(restored.has_cleared_recovery(&conv));
    }

    #[test]
    fn opening_edit_does_not_cache_unchanged_received_history_and_gone_targets_are_purged() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        let (mut app, conv) = app(backend, "alice");
        let mut thread = Thread::default();
        thread.msgs.data = Some(vec![message(42, None, false)]);
        app.threads.insert(conv.clone(), thread);
        drop(app.update_inner(Msg::StartEdit(42)));
        app.threads.clear(); // Pagination must not turn untouched history into user work.
        assert!(app.recovery_snapshot().conversations.is_empty());
        app.set_draft(&conv, "user-authored correction");
        assert_eq!(app.recovery_snapshot().conversations[&conv.0].draft.text.expose().trim_end(), "user-authored correction");
        app.unsent.edits.insert((conv.clone(), 42), SecretString::new("pending correction".into()));
        app.unsent.exploding_edits.insert((conv.clone(), 42));
        app.purge_deleted(&conv, 42);
        assert!(!app.unsent.edits.contains_key(&(conv.clone(), 42)));
        assert!(!app.unsent.exploding_edits.contains(&(conv, 42)));
    }

    #[test]
    fn omitted_and_public_destinations_keep_reviewable_work_without_sending_or_rebinding() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        let (mut app, conv) = app(backend.clone(), "alice");
        app.set_draft(&conv, "keep this unavailable draft");
        drop(app.checkpoint_unsent());
        app.inbox.data = Some(vec![]);
        app.close_omitted_chats(|id| id == &conv);
        assert_eq!(app.unavailable_work(), vec![(conv.clone(), "alice".into())]);
        app.set_recovery_dialog(true);
        assert!(app.recovery_dialog_open());
        assert!(app.unavailable_work_text(&conv).unwrap().contains("keep this unavailable draft"));
        // A public destination can be usable by ID without being a sidebar row.
        let mut public = super::super::tests::summary(&conv);
        public.public = true;
        app.inbox.data = Some(vec![public]);
        assert!(app.can_compose_in(&conv) && !app.unavailable_work().is_empty());
        // A stale discard is ignored if the chat becomes an ordinary listed destination.
        app.inbox.data.as_mut().unwrap()[0].public = false;
        app.discard_unavailable_work(&conv);
        assert!(!app.drafts[&conv].is_empty());
        app.inbox.data = Some(vec![]);
        app.unsent.edits.insert((conv.clone(), 42), SecretString::new("pending edit".into()));
        assert!(!app.can_discard_unavailable_work(&conv));
        app.discard_unavailable_work(&conv);
        assert!(!app.drafts[&conv].is_empty(), "a late discard cannot detach a running send or edit");
        app.unsent.edits.clear();
        assert!(app.can_discard_unavailable_work(&conv));
        app.discard_unavailable_work(&conv);
        drop(app.checkpoint_unsent());
        drop(app.begin_global_lock());
        let (restored, _) = self::app(backend.clone(), "alice");
        assert!(restored.drafts.is_empty() && restored.outboxes.is_empty());
        assert!(backend.send_requests().is_empty());
    }

    #[tokio::test]
    async fn network_send_waits_for_the_durable_checkpoint_ticket() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        backend.login("alice".into(), Secret::new("synthetic ".repeat(12)), None).await.unwrap();
        let (mut app, conv) = app(backend.clone(), "alice");
        let (ready, gate) = tokio::sync::watch::channel(false);
        backend.gate_recovery_for_test(gate);
        let task = app.send_text(conv.clone(), "wait until encrypted and durable".into(), None);
        let mut actions = iced_runtime::task::into_stream(task).unwrap();
        // A normal mock post would complete during this interval. Draining UI
        // effects must not let it pass the deliberately blocked durable ticket.
        let early = tokio::time::timeout(Duration::from_millis(500), async {
            while let Some(action) = actions.next().await {
                if let iced_runtime::Action::Output(Msg::Data(_, data)) = action
                    && matches!(*data, Data::Sent(..)) { return; }
            }
        }).await;
        assert!(early.is_err(), "posting must wait for durable recovery storage");
        ready.send_replace(true);
        let delivered = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(action) = actions.next().await {
                if let iced_runtime::Action::Output(Msg::Data(_, data)) = action
                    && let Data::Sent(target, _, Ok(_)) = *data { return target; }
            }
            panic!("synthetic send did not finish")
        }).await.unwrap();
        assert_eq!(delivered, conv);
    }
}
