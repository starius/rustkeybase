//! The interface between the GUI and whatever does the actual work.
//!
//! The GUI only sees [`Backend`]: every call is an async future (run via
//! `iced::Task::perform`) and pushes arrive through [`Backend::events`]
//! (run as an `iced::Subscription`). `MockBackend` implements it with fake
//! data; the kbcore client will implement the same trait.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::Arc;

use iced::futures::{Future, Stream};

/// Passwords and paper keys: wiped from memory when dropped.
pub type Secret = zeroize::Zeroizing<String>;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = Result<T, BackendError>> + Send>>;
pub type EventStream = Pin<Box<dyn Stream<Item = Event> + Send>>;

/// Opaque conversation id (hex conv id for the real backend).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConvId(pub String);

/// Message id within a conversation (server-assigned, increasing).
pub type MsgId = u64;

/// Client-generated id of an outgoing message, stable across retries so the
/// backend can dedupe (the real backend uses it as the chat outbox ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboxId(pub [u8; 16]);

impl OutboxId {
    pub fn random() -> Self {
        let mut b = [0; 16];
        getrandom::fill(&mut b).expect("OS random number generator failed");
        Self(b)
    }
}

/// Unix time in milliseconds.
pub type Timestamp = i64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError(pub String);

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<E: std::error::Error> From<E> for BackendError {
    fn from(e: E) -> Self {
        Self(e.to_string())
    }
}

/// What exists on disk at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultState {
    /// First run: the user must choose a password.
    Missing,
    /// A vault exists and must be unlocked.
    Locked,
}

/// Result of unlocking: the account stored in the vault, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub username: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvSummary {
    pub id: ConvId,
    /// Display name: team name, or comma-separated participants without self.
    pub name: String,
    pub snippet: String,
    pub unread: bool,
    /// Last message id the user has read (for the "new messages" line).
    pub read_upto: MsgId,
    pub last_ts: Timestamp,
    pub is_team: bool,
    /// Channel name for big-team conversations.
    pub channel: Option<String>,
    /// Participants (including self) for 1:1 / group chats.
    pub participants: Vec<String>,
    /// Set when the conversation could not be verified/loaded; it is still listed.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Text(String),
    /// Something we can't render in v1 (attachment, exploding, unsupported...).
    Placeholder(String),
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    Verified,
    /// Shown, but with a warning (e.g. key revoked after the message was sent).
    Warning(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: MsgId,
    pub sender: String,
    pub sender_device: String,
    pub ts: Timestamp,
    pub body: Body,
    pub edited: bool,
    pub verification: Verification,
    /// Emoji -> usernames who reacted (read-only in v1).
    pub reactions: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    Connecting,
    Connected,
    Offline,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A new message arrived (or an existing one was edited/deleted: same id).
    NewMessage(ConvId, ChatMessage),
    /// Inbox metadata changed (new conversation, snippet, unread state).
    ConvUpdated(ConvSummary),
    Connection(Connection),
    /// Events were lost (the receiver lagged): refetch the inbox and threads.
    Resync,
}

pub trait Backend: Send + Sync + 'static {
    fn vault_state(&self) -> BoxFuture<VaultState>;
    /// First run: create the vault encrypted under `password`.
    fn create_vault(&self, password: Secret) -> BoxFuture<()>;
    /// Unlock the vault. `Ok(None)` means it holds no account yet (show login).
    fn unlock(&self, password: Secret) -> BoxFuture<Option<Account>>;
    /// Log in as the user's paper-key device and store it in the vault.
    fn login(&self, username: String, paper_key: Secret) -> BoxFuture<Account>;
    /// Drop all secrets from memory and stop pushing events; `unlock` is needed
    /// again. The GUI waits for this before allowing a new unlock.
    fn lock(&self) -> BoxFuture<()>;
    fn inbox(&self) -> BoxFuture<Vec<ConvSummary>>;
    /// The most recent messages, oldest first.
    fn thread(&self, conv: ConvId) -> BoxFuture<Vec<ChatMessage>>;
    /// Send `text`; calling again with the same `outbox_id` is a retry and
    /// must not produce a second message.
    fn send(&self, conv: ConvId, outbox_id: OutboxId, text: String) -> BoxFuture<ChatMessage>;
    fn mark_read(&self, conv: ConvId, upto: MsgId) -> BoxFuture<()>;
    /// Push events. Called once after login; the stream should live forever.
    fn events(&self) -> EventStream;
}

/// Cheap clonable handle; hashable so it can key an `iced::Subscription`.
#[derive(Clone)]
pub struct Handle(pub Arc<dyn Backend>);

impl Hash for Handle {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (Arc::as_ptr(&self.0) as *const () as usize).hash(state);
    }
}

impl std::ops::Deref for Handle {
    type Target = dyn Backend;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}
