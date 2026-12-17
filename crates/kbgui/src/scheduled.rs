//! The GUI's account-local scheduled message interface.
use crate::backend::*;
pub use kbcore::scheduled::{
    OverduePolicy, ScheduledDraft, ScheduledId, ScheduledMessage, ScheduledReceipt, ScheduledStatus,
};

#[derive(Clone, Debug, Default)]
pub struct ScheduleSnapshot {
    pub messages: Vec<ScheduledMessage>,
    pub receipts: Vec<ScheduledReceipt>,
    pub policy: OverduePolicy,
}

/// A durable local mutation succeeded. An unavailable refresh must not turn this
/// acknowledgement into a failed save that the user could repeat as a new message.
#[derive(Clone, Debug, Default)]
pub struct ScheduleCommit {
    pub snapshot: Option<ScheduleSnapshot>,
}

#[derive(Clone, Debug)]
pub enum ScheduleAction {
    Create {
        conv: ConvId,
        draft: ScheduledDraft,
        at: i64,
    },
    Update {
        id: ScheduledId,
        revision: u64,
        draft: ScheduledDraft,
        at: i64,
    },
    Cancel(ScheduledId, u64),
    /// Only a local copy is removed; an earlier delivery may already exist on Keybase.
    Forget(ScheduledId, u64),
    SendNow(ScheduledId, u64),
    Retry(ScheduledId, u64),
    Policy(OverduePolicy),
}

#[derive(Clone, Debug, Default)]
pub struct SchedulePoll {
    pub changed: bool,
    pub sent: Option<(ScheduledReceipt, ChatMessage)>,
}
