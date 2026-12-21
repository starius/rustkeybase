//! Total unread counts, ordered by the server's inbox version. Only a complete CLEAR
//! snapshot establishes zero for absent conversations (Go badges/badgestate.go).

use crate::chat::{UnreadSync, UnreadTotalSnapshot};
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Totals {
    values: HashMap<Vec<u8>, Option<u32>>,
    complete: bool,
    version: Option<u64>,
}

impl Totals {
    fn supersedes(&self, version: Option<u64>) -> bool {
        matches!((self.version, version), (Some(previous), Some(version)) if previous > version)
    }

    pub(super) fn get(&self, conv: &[u8]) -> Option<u32> {
        self.values
            .get(conv)
            .copied()
            .unwrap_or(self.complete.then_some(0))
    }

    pub(super) fn snapshot(&mut self, snapshot: UnreadTotalSnapshot) {
        if snapshot.ignore == Some(true) {
            return;
        }
        let (Some(version), Some(sync), Some(false)) =
            (snapshot.version, snapshot.sync, snapshot.ignore)
        else {
            // A malformed snapshot does not establish zero or a trustworthy ordering.
            self.values.clear();
            self.complete = false;
            return;
        };
        if self.supersedes(Some(version)) {
            return;
        }
        if sync == UnreadSync::Clear {
            self.values.clear();
            self.complete = true;
        }
        self.version = Some(version);
        for update in snapshot.updates {
            self.apply(&update.conv, update.total, update.diff);
        }
    }

    pub(super) fn update(
        &mut self,
        conv: &[u8],
        total: Option<i64>,
        diff: bool,
        version: Option<u64>,
    ) -> Option<u32> {
        let Some(version) = version else {
            self.values.insert(conv.to_vec(), None);
            return None;
        };
        if self.supersedes(Some(version)) {
            return self.get(conv);
        }
        self.version = Some(version);
        self.apply(conv, total, diff)
    }

    fn apply(&mut self, conv: &[u8], total: Option<i64>, diff: bool) -> Option<u32> {
        let next = total
            .and_then(|total| {
                if diff {
                    self.get(conv)
                        .map(|previous| i64::from(previous).saturating_add(total))
                } else {
                    Some(total)
                }
            })
            .map(|next| next.clamp(0, i64::from(u32::MAX)) as u32);
        // Explicit unknown entries override the zero implied by an otherwise full snapshot.
        self.values.insert(conv.to_vec(), next);
        next
    }
}

/// Keep the notifying count and total from the same observation. `None` also means
/// that callers must not emit unread events for this stale push.
pub(super) fn install_push(
    desktop: &mut HashMap<Vec<u8>, u32>,
    total: &mut Totals,
    conv: &[u8],
    count: i64,
    unread_total: Option<i64>,
    diff: bool,
    version: Option<u64>,
) -> Option<(u32, Option<u32>)> {
    if total.supersedes(version) {
        return None;
    }
    let current = desktop.entry(conv.to_vec()).or_default();
    let next = if diff { i64::from(*current).saturating_add(count) } else { count };
    *current = next.clamp(0, i64::from(u32::MAX)) as u32;
    Some((*current, total.update(conv, unread_total, diff, version)))
}

pub(super) fn install_inbox_snapshot(
    desktop: &mut HashMap<Vec<u8>, u32>,
    total: &mut Totals,
    counts: crate::chat::UnreadCounts,
) {
    if total.supersedes(counts.total.version) {
        return;
    }
    *desktop = counts.desktop;
    total.snapshot(counts.total);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::UnreadTotalUpdate;

    fn clear(version: u64) -> UnreadTotalSnapshot {
        UnreadTotalSnapshot {
            version: Some(version),
            sync: Some(UnreadSync::Clear),
            ignore: Some(false),
            updates: vec![],
        }
    }

    #[test]
    fn total_deltas_require_a_baseline_and_saturate() {
        let mut totals = Totals::default();
        assert_eq!(totals.update(&[1; 32], Some(3), true, Some(1)), None);
        assert_eq!(totals.update(&[1; 32], Some(10), false, Some(2)), Some(10));
        assert_eq!(totals.update(&[1; 32], Some(-2), true, Some(3)), Some(8));
        assert_eq!(totals.update(&[1; 32], Some(-30), true, Some(4)), Some(0));
        assert_eq!(
            totals.update(&[1; 32], Some(i64::MAX), false, Some(5)),
            Some(u32::MAX)
        );
        assert_eq!(
            totals.update(&[1; 32], Some(i64::MAX), true, Some(6)),
            Some(u32::MAX)
        );
        assert_eq!(totals.update(&[1; 32], None, true, Some(7)), None);
        assert_eq!(totals.update(&[1; 32], Some(1), true, Some(8)), None);
    }

    #[test]
    fn clear_snapshot_gives_absent_and_new_conversations_a_zero_baseline() {
        let mut totals = Totals::default();
        totals.snapshot(clear(10));
        assert_eq!(totals.get(&[1; 32]), Some(0));
        assert_eq!(totals.update(&[1; 32], Some(1), true, Some(11)), Some(1));
        assert_eq!(totals.update(&[1; 32], Some(9), true, Some(12)), Some(10));
        // An older full snapshot cannot undo messages learned from newer pushes.
        totals.snapshot(clear(11));
        assert_eq!(totals.get(&[1; 32]), Some(10));
        assert_eq!(totals.update(&[1; 32], Some(-10), true, Some(11)), Some(10));
        // A missing/unordered value remains explicitly unknown despite full coverage.
        assert_eq!(totals.update(&[1; 32], None, true, Some(13)), None);
        assert_eq!(totals.update(&[1; 32], Some(1), true, Some(14)), None);
        totals.snapshot(clear(14));
        assert_eq!(totals.get(&[1; 32]), Some(0));
    }

    #[test]
    fn damaged_incremental_or_ignored_snapshots_never_invent_complete_coverage() {
        let mut totals = Totals::default();
        totals.snapshot(UnreadTotalSnapshot {
            version: Some(1),
            sync: Some(UnreadSync::Incremental),
            ignore: Some(false),
            updates: vec![UnreadTotalUpdate {
                conv: vec![1; 32],
                total: Some(7),
                diff: false,
            }],
        });
        assert_eq!(totals.get(&[1; 32]), Some(7));
        assert_eq!(totals.get(&[2; 32]), None);
        let mut ignored = clear(2);
        ignored.ignore = Some(true);
        totals.snapshot(ignored);
        assert_eq!(totals.get(&[1; 32]), Some(7));
        totals.snapshot(UnreadTotalSnapshot::default());
        assert_eq!(totals.get(&[1; 32]), None);
        assert_eq!(totals.get(&[2; 32]), None);
        assert_eq!(totals.update(&[2; 32], Some(7), false, None), None);
        assert_eq!(totals.update(&[2; 32], Some(7), false, Some(2)), Some(7));
    }
}

/// One conversation's unread metadata. A complete snapshot implies zero for absent IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadBadge {
    pub conv: String,
    pub desktop: u32,
    pub total: Option<u32>,
}

const MAX_BADGE_CONVERSATIONS: usize = 50_000;

fn badge_snapshot_version(counts: &crate::chat::UnreadCounts) -> crate::Result<u64> {
    use crate::chat::UnreadSync;
    let version = counts
        .total
        .version
        .ok_or_else(|| super::client_err("Unread snapshot has no version."))?;
    let complete = counts.total.sync == Some(UnreadSync::Clear)
        || version == 0
            && counts.total.sync == Some(UnreadSync::Current)
            && counts.total.updates.is_empty();
    if !complete
        || counts.total.ignore != Some(false)
        || !counts.desktop_complete
        || counts.desktop.len() > MAX_BADGE_CONVERSATIONS
        || counts.total.updates.len() != counts.desktop.len()
        || counts.total.updates.iter().any(|update| {
            update.diff || update.conv.len() != 32 || !counts.desktop.contains_key(&update.conv)
        })
        || counts.desktop.keys().any(|id| id.len() != 32)
    {
        return Err(super::client_err(
            "Unread snapshot is incomplete or invalid.",
        ));
    }
    Ok(version)
}

fn install_badge_snapshot(
    desktop: &mut HashMap<Vec<u8>, u32>,
    total: &mut Totals,
    mut counts: crate::chat::UnreadCounts,
) -> crate::Result<Vec<UnreadBadge>> {
    let version = badge_snapshot_version(&counts)?;
    if version == 0 && counts.total.sync == Some(crate::chat::UnreadSync::Current) {
        counts.total.sync = Some(crate::chat::UnreadSync::Clear);
    }
    if total.supersedes(Some(version)) {
        return Err(super::client_err(
            "A newer unread update superseded this snapshot.",
        ));
    }
    *desktop = counts.desktop;
    total.snapshot(counts.total);
    let mut result: Vec<_> = desktop
        .iter()
        .map(|(conv, desktop)| UnreadBadge {
            conv: hex::encode(conv),
            desktop: *desktop,
            total: total.get(conv),
        })
        .collect();
    result.sort_by(|a, b| a.conv.cmp(&b.conv));
    Ok(result)
}

impl super::Client {
    /// Refresh badges only. This never fetches messages, sigchains, teams or attachments.
    pub async fn unread_badges(&self) -> crate::Result<Vec<UnreadBadge>> {
        let online = self.online().await?;
        online
            .guard(super::timed("unread badges", async {
                let counts = crate::chat::unread_badge_snapshot(&online.rpc().await?).await?;
                // Use the same lock order as badge pushes.
                let mut desktop = online.unread.lock().unwrap();
                let mut total = online.unread_total.lock().unwrap();
                install_badge_snapshot(&mut desktop, &mut total, counts)
            }))
            .await
    }
}

#[cfg(test)]
mod badge_tests {
    use super::*;
    use crate::chat::{UnreadCounts, UnreadSync, UnreadTotalSnapshot, UnreadTotalUpdate};

    fn complete() -> UnreadCounts {
        UnreadCounts {
            desktop: [(vec![1; 32], 2)].into(),
            desktop_complete: true,
            total: UnreadTotalSnapshot {
                version: Some(5),
                sync: Some(UnreadSync::Clear),
                ignore: Some(false),
                updates: vec![UnreadTotalUpdate {
                    conv: vec![1; 32],
                    total: Some(8),
                    diff: false,
                }],
            },
        }
    }

    async fn badge_client() -> (
        std::path::PathBuf, std::sync::Arc<super::super::Online>,
        super::super::Client, tokio::io::DuplexStream,
    ) {
        use super::super::{Client, Lock, tests::dispatcher_session};
        use crate::{api::Session, conn::ChatConn, crypto::SigningKey, rpc::Rpc};
        use std::sync::Arc;
        let (rpc, server) = Rpc::test_connection();
        let (directory, mut online, _) = dispatcher_session(ChatConn::in_memory(rpc));
        // Keep a valid synthetic session so the old syncAll implementation reaches
        // the fake server, rather than failing before the relevant RPC is sent.
        let session = Arc::new(Session::new(&"11".repeat(16), &"22".repeat(16),
            SigningKey::from_seed(&[4; 32])).unwrap());
        let api = online.api.with_session(session);
        Arc::get_mut(&mut online).unwrap().api = api;
        let client = Client::new(directory.join("vault.bin"));
        *client.shared.state.lock().await = Lock::Unlocked {
            store: online.store.clone(),
            session: Arc::new(tokio::sync::OnceCell::new_with(Some(online.clone()))),
        };
        (directory, online, client, server)
    }

    fn wire_badges(version: u64, sync: i64, counts: Option<(u32, u32)>) -> crate::msgpack::Value {
        use crate::msgpack::{Value, bin, map};
        let updates = counts.into_iter().map(|(desktop, total)| map([
            ("convID", bin(vec![1; 32])), ("diff", false.into()),
            ("unreadMessages", total.into()),
            ("unreadNotifyingMessages", Value::Map(vec![(0.into(), desktop.into())])),
        ])).collect();
        map([
            ("inboxVers", version.into()), ("ignore", false.into()),
            ("inboxSyncStatus", sync.into()), ("updates", Value::Array(updates)),
        ])
    }

    async fn refresh_wire_badges(
        client: &super::super::Client, server: &mut tokio::io::DuplexStream,
        mut reply: crate::msgpack::Value,
    ) -> crate::Result<Vec<UnreadBadge>> {
        use crate::{chat::tests::{action_request, action_response}, msgpack::{Value, map}};
        let (result, (method, argument)) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(client.unread_badges(), async {
                let request = action_request(server).await;
                let method = request[2].as_str().unwrap().to_string();
                let argument = request[3].as_array().unwrap()[0].clone();
                if method == "chat.1.remote.syncAll" {
                    // Match the live failure: a valid absolute update map but nonzero
                    // INCREMENTAL coverage, which cannot replace all attention counts.
                    let Value::Map(fields) = &mut reply else { unreachable!() };
                    fields.iter_mut().find(|(key, _)| key.as_str() == Some("inboxSyncStatus")).unwrap().1 = 1.into();
                    reply = map([("badge", reply)]);
                }
                action_response(server, &request, reply).await;
                (method, argument)
            })
        }).await.expect("badge refresh and its RPC reply must finish");
        assert_eq!(method, "chat.1.remote.GetUnreadUpdateFull");
        assert_eq!(argument, map([("inboxVers", 0.into())]), "no session token or connection-sync arguments");
        result
    }

    #[tokio::test]
    async fn policy_badge_refreshes_use_full_snapshots_on_the_existing_connection() {
        let (directory, online, client, mut server) = badge_client().await;
        let conv = vec![1; 32];
        // Muting changes important activity, not the unread-message total.
        for (version, counts) in [(10, Some((2, 8))), (11, Some((0, 8))),
            (12, Some((2, 8))), (13, Some((3, 9))), (14, None)] {
            let result = refresh_wire_badges(&client, &mut server, wire_badges(version, 2, counts)).await.unwrap();
            match counts {
                Some((desktop, total)) => {
                    assert_eq!(result, vec![UnreadBadge { conv: hex::encode(&conv), desktop, total: Some(total) }]);
                    assert_eq!(online.unread.lock().unwrap()[&conv], desktop);
                    assert_eq!(online.unread_total.lock().unwrap().get(&conv), Some(total));
                }
                None => {
                    assert!(result.is_empty());
                    assert!(online.unread.lock().unwrap().is_empty());
                    assert_eq!(online.unread_total.lock().unwrap().get(&conv), Some(0), "CLEAR establishes zero for absent chats");
                }
            }
        }
        client.lock().await;
        drop((online, client, server));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn unsafe_badge_replies_leave_both_prior_count_caches_unchanged() {
        use crate::msgpack::Value;
        let (directory, online, client, mut server) = badge_client().await;
        let conv = vec![1; 32];
        refresh_wire_badges(&client, &mut server, wire_badges(100, 2, Some((2, 8)))).await.unwrap();
        for case in ["ignored", "incremental", "missing updates", "wrong updates type", "wrong counter map", "stale"] {
            let mut reply = wire_badges(if case == "stale" { 99 } else { 101 },
                if case == "incremental" { 1 } else { 2 }, Some((9, 99)));
            let Value::Map(fields) = &mut reply else { unreachable!() };
            match case {
                "ignored" => fields.iter_mut().find(|(key, _)| key.as_str() == Some("ignore")).unwrap().1 = true.into(),
                "missing updates" => fields.retain(|(key, _)| key.as_str() != Some("updates")),
                "wrong updates type" => fields.iter_mut().find(|(key, _)| key.as_str() == Some("updates")).unwrap().1 = "invalid".into(),
                "wrong counter map" => {
                    let Value::Array(updates) = &mut fields.iter_mut().find(|(key, _)| key.as_str() == Some("updates")).unwrap().1 else { unreachable!() };
                    let Value::Map(update) = &mut updates[0] else { unreachable!() };
                    update.iter_mut().find(|(key, _)| key.as_str() == Some("unreadNotifyingMessages")).unwrap().1 = Value::Nil;
                }
                _ => {},
            }
            assert!(refresh_wire_badges(&client, &mut server, reply).await.is_err(), "{case}");
            assert_eq!(online.unread.lock().unwrap()[&conv], 2, "{case}");
            assert_eq!(online.unread_total.lock().unwrap().get(&conv), Some(8), "{case}");
        }
        client.lock().await;
        drop((online, client, server));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn stale_pushes_change_neither_badge_count_and_produce_no_events() {
        let conv = vec![1; 32];
        for current in [0, 3] {
            let mut desktop = [(conv.clone(), current)].into();
            let mut total = Totals::default();
            total.update(&conv, Some(8), false, Some(7));
            for (count, diff) in [(1, false), (0, false), (2, true), (-2, true)] {
                assert_eq!(
                    install_push(&mut desktop, &mut total, &conv, count, Some(0), diff, Some(6)),
                    None,
                    "stale pushes must not produce an event payload"
                );
                assert_eq!(desktop[&conv], current);
                assert_eq!(total.get(&conv), Some(8));
            }
            // Equal-version updates and legacy unordered updates retain their behavior.
            assert_eq!(install_push(&mut desktop, &mut total, &conv, 4, Some(9), false, Some(7)), Some((4, Some(9))));
            assert_eq!(install_push(&mut desktop, &mut total, &conv, -1, Some(-1), true, Some(8)), Some((3, Some(8))));
            assert_eq!(install_push(&mut desktop, &mut total, &conv, 2, Some(1), false, None), Some((2, None)));
        }
    }

    #[test]
    fn inbox_snapshot_keeps_both_counts_when_a_newer_push_won() {
        let conv = vec![1; 32];
        let mut desktop = [(conv.clone(), 0)].into();
        let mut total = Totals::default();
        total.update(&conv, Some(8), false, Some(7));
        install_inbox_snapshot(&mut desktop, &mut total, complete());
        assert_eq!(desktop[&conv], 0, "an older mention count must not revive attention");
        assert_eq!(total.get(&conv), Some(8));

        let mut current = complete();
        current.total.version = Some(7);
        install_inbox_snapshot(&mut desktop, &mut total, current);
        assert_eq!(desktop[&conv], 2, "equal-version snapshot behavior is preserved");
        assert_eq!(total.get(&conv), Some(8));
    }

    #[test]
    fn attention_refresh_requires_a_complete_modern_bounded_snapshot() {
        assert_eq!(badge_snapshot_version(&complete()).unwrap(), 5);
        let mut counts = complete();
        counts.desktop_complete = false;
        assert!(badge_snapshot_version(&counts).is_err());
        let mut counts = complete();
        counts.total.sync = Some(UnreadSync::Incremental);
        assert!(badge_snapshot_version(&counts).is_err());
        let mut counts = complete();
        counts.total.ignore = Some(true);
        assert!(badge_snapshot_version(&counts).is_err());
        let mut counts = complete();
        counts.total.updates[0].diff = true;
        assert!(badge_snapshot_version(&counts).is_err());
        let mut counts = complete();
        counts.total.updates[0].conv = vec![2; 31];
        assert!(badge_snapshot_version(&counts).is_err());
        let mut counts = complete();
        counts.total.updates.push(counts.total.updates[0].clone());
        assert!(badge_snapshot_version(&counts).is_err());
        let mut counts = complete();
        counts.desktop = (0..=MAX_BADGE_CONVERSATIONS)
            .map(|id| {
                let mut conv = vec![0; 32];
                conv[..8].copy_from_slice(&(id as u64).to_le_bytes());
                (conv, 0)
            })
            .collect();
        assert!(badge_snapshot_version(&counts).is_err());
    }
    #[test]
    fn complete_snapshot_never_overwrites_a_newer_pushed_version() {
        let mut desktop = [(vec![1; 32], 9)].into();
        let mut total = Totals::default();
        total.update(&[1; 32], Some(12), false, Some(7));
        assert!(install_badge_snapshot(&mut desktop, &mut total, complete()).is_err());
        assert_eq!(desktop[&vec![1; 32]], 9);
        assert_eq!(total.get(&[1; 32]), Some(12));
        let mut newer = complete();
        newer.total.version = Some(8);
        let snapshot = install_badge_snapshot(&mut desktop, &mut total, newer).unwrap();
        assert_eq!(snapshot[0].desktop, 2);
        assert_eq!(snapshot[0].total, Some(8));
        assert_eq!(
            total.get(&[2; 32]),
            Some(0),
            "complete snapshot zero for absent chats"
        );
    }
}
