//! Team audits in a session (S4, [`crate::audit`]): every verified team load queues the team
//! (and its ancestors) for a background Merkle audit and, when due, a box audit. One audit
//! runs at a time, never holding up chat. Histories live in the vault; a failed audit leaves a
//! warning on the team (shown in its info and as an [`Event::TeamWarning`]).

use super::{Event, OP_TIMEOUT, Online};
use crate::audit::{self, AuditFailure, AuditHistory, BoxAuditLog, BoxResult};
use crate::error::Result;
use crate::team::{Role, Team};
use crate::user::{User, UserSource};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// A team loaded again with an unchanged chain is queued again after this long.
const REQUEUE: Duration = Duration::from_secs(3600);

/// A team's audit state in the vault.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TeamAudits {
    pub merkle: Option<AuditHistory>,
    pub boxes: BoxAuditLog,
    /// The Merkle audit found the tree contradicting the team's chain (`AuditError`).
    pub merkle_failure: Option<String>,
}

impl TeamAudits {
    /// What to tell the user, if anything (the official client's wording).
    pub fn warning(&self) -> Option<String> {
        if let Some(e) = &self.merkle_failure {
            return Some(format!("Keybase is buggy, please report this: {e}"));
        }
        if self.boxes.failed_attempts >= audit::MAX_BOX_ATTEMPTS {
            let e = self.boxes.last_error.as_deref().unwrap_or("box audit failed");
            return Some(format!(
                "Keybase had a problem loading a team, please report this with `keybase log \
                 send`: {e}"
            ));
        }
        None
    }
}

/// A team's chain lengths (visible, hidden) when it was queued, and when.
type Queued = ((usize, usize), Instant);

/// Session state: the queue, and what was queued this session (team id -> chain lengths, when).
#[derive(Default)]
pub(super) struct Auditor {
    tx: std::sync::OnceLock<mpsc::UnboundedSender<Arc<Team>>>,
    seen: std::sync::Mutex<HashMap<String, Queued>>,
    /// Per team: held for a whole audit (read state, audit, write state), so background and
    /// on-demand audits never overwrite each other's results with stale snapshots.
    locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Online {
    /// Queue a freshly loaded team (and its ancestors) for auditing.
    pub(super) fn queue_audit(&self, t: &Arc<Team>) {
        let Some(tx) = self.auditor.tx.get() else { return };
        let mut seen = self.auditor.seen.lock().unwrap();
        let teams = std::iter::once(t).chain(&t.ancestors);
        for t in teams {
            let len = (t.links.len(), t.hidden_links.len());
            // Again when the chain grew, or after a while (failed attempts are retried).
            let again = seen
                .get(&t.id)
                .is_none_or(|(l, at)| *l != len || at.elapsed() > REQUEUE);
            if again {
                seen.insert(t.id.clone(), (len, Instant::now()));
                let _ = tx.send(t.clone());
            }
        }
    }

    /// The team's audit warning, if any.
    pub(super) fn audit_warning(&self, id: &str) -> Option<String> {
        self.store
            .read(|d| d.team_audits.get(id).cloned())
            .and_then(|a| a.warning())
    }

    /// Audit `t` now (`force`: as if never audited before, keeping the history) and return
    /// the stored state.
    pub(super) async fn audit_now(&self, t: &Team, force: bool) -> Result<TeamAudits> {
        self.audit_one(t, force).await?;
        Ok(self
            .store
            .read(|d| d.team_audits.get(&t.id).cloned())
            .unwrap_or_default())
    }

    async fn audit_one(&self, t: &Team, force: bool) -> Result<()> {
        let lock = self
            .auditor
            .locks
            .lock()
            .unwrap()
            .entry(t.id.clone())
            .or_default()
            .clone();
        // Owned: the vault write below finishes even if this audit is cancelled, and the
        // team's next audit waits for it.
        let held = Arc::new(lock.lock_owned().await);
        let now = crate::provision::unix_now();
        let state = self
            .store
            .read(|d| d.team_audits.get(&t.id).cloned())
            .unwrap_or_default();
        let before = state.warning();
        let mut next = state.clone();
        let me = self.me();
        let my_uv = format!("{}%{}", me.user.uid, me.user.subchain_start);
        // Restricted bots and teams seen only as an ancestor are audited without their hidden
        // chain (`AuditMode_STANDARD_NO_HIDDEN`).
        let hidden = !t.subteam_reader && t.role(&my_uv) != Role::RestrictedBot;
        if let Some(input) = audit::audit_input(t, hidden, now) {
            let due = audit::merkle_audit_due(state.merkle.as_ref(), &input);
            match due.map(|d| d || force) {
                Ok(false) => {}
                Ok(true) => {
                    let (h, r) =
                        audit::audit_team(&self.merkle, &self.api, t, state.merkle.as_ref(), &input)
                            .await;
                    if let Some(h) = h {
                        next.merkle = Some(h);
                    }
                    match r {
                        Ok(()) => next.merkle_failure = None,
                        Err(AuditFailure::Bad(e)) => next.merkle_failure = Some(e),
                        Err(AuditFailure::Transient(_)) => {}
                    }
                }
                Err(AuditFailure::Bad(e)) => next.merkle_failure = Some(e),
                Err(AuditFailure::Transient(_)) => {}
            }
        }
        // Box audits need our keys in the team: not for teams seen only as an ancestor.
        if !t.subteam_reader && (force || state.boxes.due(now)) {
            let fresh = Fresh(self);
            let mut r = audit::box_audit(&self.api, &self.merkle, t, &my_uv, &fresh).await;
            // A retry that fails again rotates the team's key and audits once more (Go's
            // `boxAuditTeamLocked`: `attemptLocked(rotateBeforeAudit)`), so a member's old
            // per-user key (e.g. a revoked device's) stops reaching the team's key.
            let failing = !matches!(r, Ok(BoxResult::Verified | BoxResult::NotAttempted(_)));
            if failing
                && state.boxes.failed_attempts > 0
                && matches!(self.rotate_team(&t.id, None).await, Ok(true))
                && let Ok(t2) = self.team(&t.id).await
            {
                r = audit::box_audit(&self.api, &self.merkle, &t2, &my_uv, &fresh).await;
            }
            let b = &mut next.boxes;
            b.last_attempt = now;
            match r {
                Ok(BoxResult::Verified | BoxResult::NotAttempted(_)) => {
                    b.failed_attempts = 0;
                    b.last_error = None;
                }
                Ok(BoxResult::Mismatch(uids)) => {
                    let mut names = Vec::new();
                    for u in &uids {
                        names.push(self.user(u).await.map_or(u.clone(), |u| u.username));
                    }
                    b.failed_attempts += 1;
                    b.last_error = Some(format!(
                        "box summary hash mismatch for {}: the team's key was not rotated after \
                         a change of their per-user key ({})",
                        t.name,
                        names.join(", ")
                    ));
                }
                Err(e) => {
                    b.failed_attempts += 1;
                    b.last_error = Some(format!("{}: {e}", t.name));
                }
            }
        }
        if next != state {
            let id = t.id.clone();
            self.store
                .update_holding(held.clone(), move |d| {
                    d.team_audits.insert(id, next);
                    Ok(true)
                })
                .await?;
        }
        let after = self.audit_warning(&t.id);
        if let Some(event) = warning_change(&t.name, before, after) {
            let _ = self.events.send(event);
        }
        Ok(())
    }
}

/// Report recovery as well as failure, while the per-team lock still orders the events.
fn warning_change(team: &str, before: Option<String>, after: Option<String>) -> Option<Event> {
    if before == after { return None; }
    match after {
        Some(message) => Some(Event::TeamWarning { team: team.into(), message }),
        None => before.map(|message| Event::TeamWarningCleared { team: team.into(), message }),
    }
}

/// Users loaded fresh (a box audit compares their current per-user keys).
struct Fresh<'a>(&'a Online);

impl UserSource for Fresh<'_> {
    async fn user(&self, uid: &str) -> Result<User> {
        crate::ephemeral::EkHost::user_fresh(self.0, uid).await
    }
}

/// The session's auditor task: audits queued teams one at a time until the session closes.
pub(super) fn spawn_auditor(o: &Arc<Online>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Arc<Team>>();
    let _ = o.auditor.tx.set(tx);
    let weak = Arc::downgrade(o);
    let mut closed = o.closed.subscribe();
    tokio::spawn(async move {
        loop {
            let t = tokio::select! {
                _ = closed.wait_for(|c| *c) => return,
                t = rx.recv() => match t {
                    Some(t) => t,
                    None => return,
                },
            };
            let Some(o) = weak.upgrade() else { return };
            // Several minutes at most: an audit is many Merkle lookups.
            let r = tokio::time::timeout(4 * OP_TIMEOUT, o.guard(o.audit_one(&t, false))).await;
            o.outcome(module_path!(), "team audit", &r);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recovered_audit_retracts_its_exact_warning_and_new_failures_are_reported() {
        let mut state = TeamAudits::default();
        state.boxes.failed_attempts = audit::MAX_BOX_ATTEMPTS;
        state.boxes.last_error = Some("box summary hash mismatch".into());
        let old = state.warning();
        assert!(matches!(warning_change("team", None, old.clone()), Some(Event::TeamWarning { team, message })
            if team == "team" && old.as_deref() == Some(message.as_str())));
        assert!(warning_change("team", old.clone(), old.clone()).is_none());
        state.boxes.failed_attempts = 0;
        state.boxes.last_error = None;
        assert!(matches!(warning_change("team", old.clone(), state.warning()), Some(Event::TeamWarningCleared { team, message })
            if team == "team" && old.as_deref() == Some(message.as_str())));
        // A remaining Merkle failure stays visible even when the box audit recovers.
        state.merkle_failure = Some("tree contradicts the chain".into());
        assert!(matches!(warning_change("team", old, state.warning()), Some(Event::TeamWarning { message, .. })
            if message.contains("tree contradicts the chain")));
        assert!(warning_change("team", None, None).is_none());
    }
}
