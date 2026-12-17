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
        if self.version.is_some_and(|previous| version < previous) {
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
        if self.version.is_some_and(|previous| version < previous) {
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
