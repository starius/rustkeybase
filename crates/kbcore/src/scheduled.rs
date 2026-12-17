//! Account-local scheduled texts. The queue lives only inside the authenticated encrypted
//! vault; it contains no credentials and never creates conversations or chooses recipients.

use crate::vault::SecretString;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type ScheduledId = [u8; 16];

/// A choice for times missed while the account was locked or the application was closed.
/// Enabling automatic delivery also releases messages held solely for a missed time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverduePolicy {
    #[default]
    HoldForReview,
    SendAutomatically,
}

/// Text and its original send options. `Debug` redacts the body, which is wiped on drop.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledDraft {
    pub text: SecretString,
    pub reply_to: Option<u64>,
    /// An explicitly selected exploding lifetime, in seconds; the chat's current retention
    /// policy is applied again at delivery and can shorten it.
    pub lifetime: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledStatus {
    #[default]
    Pending,
    Review,
    Sending,
    /// A delivery may have reached Keybase. The body and outbox id are immutable; an
    /// explicit retry reuses both, so a lost acknowledgement cannot post a duplicate.
    Uncertain,
    RetryPending,
    /// The local plaintext copy of an attempted exploding message reached its deadline.
    Expired,
}

impl ScheduledStatus {
    pub fn editable(self) -> bool {
        matches!(self, Self::Pending | Self::Review)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledMessage {
    pub id: ScheduledId,
    /// The exact existing conversation chosen by the user, never an address to resolve.
    pub conv: String,
    pub draft: ScheduledDraft,
    pub send_at_ms: i64,
    pub created_at_ms: i64,
    /// Every mutation changes this revision, fencing stale editors and buttons.
    pub revision: u64,
    pub status: ScheduledStatus,
    /// The local plaintext deadline of an attempted exploding message. This view hint
    /// lets a GUI wipe stale snapshots; the authoritative deadline is stored separately.
    #[serde(skip)]
    pub plaintext_until_ms: Option<i64>,
    /// A missed time held on account unlock, rather than a failure during delivery.
    pub overdue: bool,
    /// Fixed local descriptions/error kinds only; no server or message text is retained.
    pub error: Option<String>,
}

/// Durable acknowledgement of a successful, verified send. It intentionally retains no
/// message body, including for exploding messages. It retains unread attention until the
/// user opens its chat, separately recording whether a notification was already delivered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledReceipt {
    pub id: ScheduledId,
    pub conv: String,
    pub message_id: u64,
    pub sent_at_ms: i64,
    pub scheduled_at_ms: i64,
    #[serde(default)]
    pub notified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Owner {
    pub uid: String,
    pub device_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredMessage {
    pub message: ScheduledMessage,
    pub owner: Owner,
    /// A send can only be claimed under the exact currently unlocked store.
    pub claim_store: Option<u64>,
    /// Never lengthened, even when retention relaxes or the application restarts.
    pub prepared_lifetime: Option<u64>,
    pub plaintext_until_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredReceipt {
    pub receipt: ScheduledReceipt,
    pub owner: Owner,
}

/// Serialized only as a field of [`crate::vault::VaultState`]. Its fields are private so
/// external consumers use the revision-checked client operations instead of mutating it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledStore {
    pub(crate) policy: OverduePolicy,
    pub(crate) messages: BTreeMap<ScheduledId, StoredMessage>,
    pub(crate) receipts: BTreeMap<ScheduledId, StoredReceipt>,
}

/// The newly confirmed message is available for the open thread, but is never kept inside
/// a receipt. Notification text can simply say "Scheduled message sent".
#[derive(Clone, Debug)]
pub struct ScheduledSent {
    pub receipt: ScheduledReceipt,
    pub message: crate::client::ChatMessage,
}

#[derive(Clone, Debug, Default)]
pub struct ScheduledPoll {
    /// Refresh the queue after recovery, an attempted send, expiry, or a held overdue time.
    pub changed: bool,
    pub sent: Option<ScheduledSent>,
}
