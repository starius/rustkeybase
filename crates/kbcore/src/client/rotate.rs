//! Key rotation requests (CLKR) in a session: the server asks team members to rotate a team's
//! key after a member's per-user key changed (a device revoked, a PUK rotated), so the old
//! key no longer reaches the revoked device's keys. As Go (`service/team_handler.go
//! rotateTeam`, `teams/handler.go HandleRotateRequest`): load the team fresh; if it is still at
//! or below the requested generation, rotate it (here always visibly, through the same
//! verified rotation path as membership changes); then dismiss the gregor item. Pending items
//! are fetched at every (re)connect; new ones arrive as pushes. One request at a time.

use super::{OP_TIMEOUT, Online};
use crate::chat::{self, GregorItem};
use std::sync::Arc;
use tokio::sync::mpsc;

pub(super) enum Job {
    /// Fetch the pending `team.clkr` items (after connecting).
    Sync,
    Item(GregorItem),
}

impl Online {
    pub(super) fn queue_rotation(&self, job: Job) {
        if let Some(tx) = self.rotations.get() {
            let _ = tx.send(job);
        }
    }

    async fn handle_rotate_request(&self, item: &GregorItem) -> crate::error::Result<()> {
        let Some((team_id, generation)) = chat::parse_clkr(&item.body) else {
            return Ok(());
        };
        // Our own team list decides: the request only names a team and a generation.
        self.rotate_team(&team_id, Some(generation)).await?;
        if !item.msg_id.is_empty() {
            let uid = self.me().user.uid.clone();
            chat::gregor_dismiss(&self.rpc().await?, &uid, &item.msg_id).await?;
        }
        Ok(())
    }

    async fn sync_rotate_requests(&self) -> crate::error::Result<Vec<GregorItem>> {
        let uid = self.me().user.uid.clone();
        chat::gregor_state(&self.rpc().await?, &uid, &self.device_id, chat::CLKR_CATEGORY).await
    }
}

/// The session's rotation worker.
pub(super) fn spawn_rotator(o: &Arc<Online>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Job>();
    let _ = o.rotations.set(tx);
    let weak = Arc::downgrade(o);
    let mut closed = o.closed.subscribe();
    tokio::spawn(async move {
        loop {
            let job = tokio::select! {
                _ = closed.wait_for(|c| *c) => return,
                j = rx.recv() => match j {
                    Some(j) => j,
                    None => return,
                },
            };
            let Some(o) = weak.upgrade() else { return };
            let items = match job {
                Job::Item(i) => vec![i],
                Job::Sync => match tokio::time::timeout(OP_TIMEOUT, o.guard(o.sync_rotate_requests())).await {
                    Ok(Ok(items)) => items,
                    r => {
                        crate::log::outcome(module_path!(), "key rotation request sync", &r);
                        continue;
                    }
                },
            };
            for item in items {
                // A failure leaves the item for the next connect (or another member).
                let r = tokio::time::timeout(2 * OP_TIMEOUT, o.guard(o.handle_rotate_request(&item)))
                    .await;
                crate::log::outcome(module_path!(), "key rotation", &r);
            }
        }
    });
}
