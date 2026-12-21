//! The selector lists signed-in accounts, named vault errors and unacknowledged revocations.
//! Pending provisioning and dismissed revoked vaults remain durable recovery data.
use super::*;

impl Host {
    pub(super) fn dismissed(&self, id: AccountId) -> bool {
        self.store.as_ref().is_some_and(|store| {
            store
                .entries()
                .iter()
                .any(|entry| entry.id == id && entry.dismissed)
        })
    }

    pub(super) fn selector_entry(&self, entry: &Entry) -> bool {
        // A background failure must leave the registered account's Retry page reachable.
        let failed_unlock = entry.app.account_label.is_some() && matches!(entry.app.screen, Screen::VaultError(_));
        !entry.retired
            && !self.dismissed(entry.id)
            && ((entry.app.is_signed_in() || failed_unlock) && entry.collision.is_none()
                || matches!(entry.app.screen, Screen::Revoked(_)))
    }

    pub(super) fn unfinished(&self, entry: &Entry) -> bool {
        !entry.retired
            && !self.dismissed(entry.id)
            && !entry.app.is_signed_in()
            && !matches!(entry.app.screen, Screen::Revoked(_) | Screen::Finishing { .. })
            && !matches!(&entry.app.screen, Screen::Signup(page) if page.account.is_some())
            && (entry.app.account_label.is_none()
                || matches!(entry.app.screen, Screen::Setup(_) | Screen::Login(_)))
    }

    pub(super) fn observe_revocation(
        &mut self,
        id: AccountId,
        epoch: u64,
        token: u64,
        window: window::Id,
    ) {
        if window != self.main_window
            || !self.focused
            || !self.current(id, epoch)
            || self.cancel_pending.contains(&id)
        {
            return;
        }
        if let Some(index) = self.index(id)
            && matches!(&self.entries[index].app.screen, Screen::Revoked(page) if page.token == token)
        {
            self.entries[index].revocation_seen = true;
            self.refresh_activity();
        }
    }

    /// Leaving a displayed revocation removes only its selector entry. Its encrypted
    /// files and wrapped account key stay available; this never performs sign-out/forget.
    pub(super) fn dismiss_seen_revocation(&mut self, id: AccountId, leaving: bool) -> Task<Msg> {
        let Some(index) = self.index(id) else {
            return Task::none();
        };
        if self.entries[index].retired
            || !self.entries[index].revocation_seen
            || !matches!(&self.entries[index].app.screen, Screen::Revoked(page) if !page.busy)
            || self.retire_pending.contains_key(&id)
            || self.cancel_pending.contains(&id)
            || (!leaving && self.active == Some(id))
        {
            return Task::none();
        }
        let result = self
            .store
            .as_mut()
            .ok_or_else(|| std::io::Error::other("The account list is unavailable."))
            .and_then(|store| store.dismiss_revoked(id));
        if let Err(error) = result {
            self.error = Some(format!("Could not save the dismissed account: {error}"));
            return Task::none();
        }
        // Add account may still be allocating the next slot. Keep this page usable until
        // that succeeds, although its selector row is already hidden.
        if self.active == Some(id) {
            return Task::none();
        }
        self.entries[index].retired = true;
        let hidden = self.entries[index].app.set_foreground(false, false);
        let close = self.entries[index].app.update(AppMsg::CloseRequested);
        self.refresh_activity();
        scoped(id, self.epoch, Task::batch([hidden, close]))
    }
}
