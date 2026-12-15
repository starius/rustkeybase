//! [`Backend`] on top of `kbcore::client::Client`.

use iced::futures::stream;
use kbcore::client as kc;
use kbcore::conn::ConnState;
use tokio::sync::broadcast::error::RecvError;

use crate::backend::*;

pub struct RealBackend {
    /// `Err` when there is no usable data directory.
    client: Result<kc::Client, String>,
}

impl RealBackend {
    pub fn new() -> Self {
        Self { client: kc::Client::with_default_vault().map_err(|e| e.to_string()) }
    }

    /// Run `f` with a clone of the client, converting errors.
    fn with<T, F, Fut>(&self, f: F) -> BoxFuture<T>
    where
        T: Send + 'static,
        F: FnOnce(kc::Client) -> Fut + Send + 'static,
        Fut: Future<Output = kbcore::Result<T>> + Send + 'static,
    {
        let client = self.client.clone();
        Box::pin(async move {
            let c = client.map_err(BackendError)?;
            f(c).await.map_err(|e| BackendError(e.to_string()))
        })
    }
}

fn conn(c: ConnState) -> Connection {
    match c {
        ConnState::Connecting => Connection::Connecting,
        ConnState::Connected => Connection::Connected,
        ConnState::Offline => Connection::Offline,
    }
}

fn summary(s: kc::ConvSummary) -> ConvSummary {
    ConvSummary {
        id: ConvId(s.id),
        name: s.name,
        snippet: s.snippet,
        unread: s.unread,
        read_upto: s.read_upto,
        last_ts: s.last_ts,
        is_team: s.is_team,
        channel: s.channel,
        participants: s.participants,
        error: s.error,
    }
}

fn message(m: kc::ChatMessage) -> ChatMessage {
    ChatMessage {
        id: m.id,
        sender: m.sender,
        sender_device: m.sender_device,
        ts: m.ts,
        body: match m.body {
            kc::MsgBody::Text(t) => Body::Text(t),
            kc::MsgBody::Placeholder(p) => Body::Placeholder(p),
            kc::MsgBody::Deleted => Body::Deleted,
        },
        edited: m.edited,
        verification: match m.verification {
            kc::Verification::Verified => Verification::Verified,
            kc::Verification::Warning(w) => Verification::Warning(w),
        },
        reactions: m.reactions,
    }
}

impl Backend for RealBackend {
    fn vault_state(&self) -> BoxFuture<VaultState> {
        self.with(|c| async move {
            Ok(match c.vault_state() {
                kc::VaultPresence::Missing => VaultState::Missing,
                kc::VaultPresence::Locked => VaultState::Locked,
            })
        })
    }

    fn create_vault(&self, password: Secret) -> BoxFuture<()> {
        self.with(|c| async move { c.create_vault(&password).await })
    }

    fn unlock(&self, password: Secret) -> BoxFuture<Option<Account>> {
        self.with(|c| async move {
            Ok(c.unlock(&password).await?.map(|a| Account { username: a.username }))
        })
    }

    fn login(&self, username: String, paper_key: Secret) -> BoxFuture<Account> {
        self.with(|c| async move {
            let a = c.login(&username, &paper_key).await?;
            Ok(Account { username: a.username })
        })
    }

    fn lock(&self) -> BoxFuture<()> {
        self.with(|c| async move {
            c.lock().await;
            Ok(())
        })
    }

    fn inbox(&self) -> BoxFuture<Vec<ConvSummary>> {
        self.with(|c| async move { Ok(c.inbox().await?.into_iter().map(summary).collect()) })
    }

    fn thread(&self, conv: ConvId) -> BoxFuture<Vec<ChatMessage>> {
        self.with(|c| async move { Ok(c.thread(&conv.0).await?.into_iter().map(message).collect()) })
    }

    fn send(&self, conv: ConvId, outbox_id: OutboxId, text: String) -> BoxFuture<ChatMessage> {
        self.with(move |c| async move { Ok(message(c.send(&conv.0, outbox_id.0, &text, None).await?)) })
    }

    fn mark_read(&self, conv: ConvId, upto: MsgId) -> BoxFuture<()> {
        self.with(move |c| async move { c.mark_read(&conv.0, upto).await })
    }

    fn events(&self) -> EventStream {
        let Ok(c) = &self.client else { return Box::pin(stream::empty()) };
        Box::pin(stream::unfold(c.subscribe(), |mut rx| async move {
            loop {
                let ev = match rx.recv().await {
                    Ok(kc::Event::NewMessage(id, m)) => Event::NewMessage(ConvId(id), message(m)),
                    Ok(kc::Event::ConvUpdated(s)) => Event::ConvUpdated(summary(s)),
                    Ok(kc::Event::Connection(s)) => Event::Connection(conn(s)),
                    Ok(_) => continue,
                    Err(RecvError::Lagged(_)) => Event::Resync,
                    Err(RecvError::Closed) => return None,
                };
                return Some((ev, rx));
            }
        }))
    }
}
