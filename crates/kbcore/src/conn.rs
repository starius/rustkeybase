//! A self-healing chat server connection: connect, authenticate, ping every 10 s (5 s timeout),
//! reconnect with exponential backoff (2 s .. 60 s), and forward chat activity pushes.
//! Dropping the [`ChatConn`] stops the background task.

use crate::api::Session;
use crate::chat::{self, Activity};
use crate::error::{Result, decode_err};
use crate::rpc::{CHAT_HOST, CHAT_PORT, Rpc};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

const PING_INTERVAL: Duration = Duration::from_secs(10);
const BACKOFF_MIN: Duration = Duration::from_secs(2);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnState {
    Connecting,
    Connected,
    Offline,
}

#[derive(Clone, Debug)]
pub enum ConnEvent {
    State(ConnState),
    Activity(Activity),
}

pub struct ChatConn {
    rpc: watch::Receiver<Option<Rpc>>,
    stop: std::sync::Mutex<Option<oneshot::Sender<()>>>,
}

impl ChatConn {
    /// Start the connection task for the session's device.
    pub fn spawn(session: Arc<Session>) -> (ChatConn, mpsc::UnboundedReceiver<ConnEvent>) {
        let (rpc_tx, rpc_rx) = watch::channel(None);
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        tokio::spawn(async move {
            tokio::select! {
                _ = run(session, rpc_tx, ev_tx) => {}
                _ = stop_rx => {}
            }
        });
        (
            ChatConn {
                rpc: rpc_rx,
                stop: std::sync::Mutex::new(Some(stop_tx)),
            },
            ev_rx,
        )
    }

    /// Stop the connection now (also done on drop).
    pub fn stop(&self) {
        self.stop.lock().unwrap().take();
    }

    /// The current connection, waiting up to `wait` for one.
    pub async fn rpc(&self, wait: Duration) -> Result<Rpc> {
        let mut rx = self.rpc.clone();
        let got = tokio::time::timeout(
            wait,
            rx.wait_for(|r| r.as_ref().is_some_and(|r| !r.is_closed())),
        )
        .await
        .map_err(|_| decode_err("chat server unreachable"))?
        .map_err(|_| decode_err("chat connection stopped"))?;
        Ok(got.clone().expect("checked above"))
    }
}

async fn connect(session: &Session) -> Result<(Rpc, mpsc::UnboundedReceiver<crate::rpc::Push>)> {
    let (rpc, pushes) = Rpc::connect(CHAT_HOST, CHAT_PORT).await?;
    chat::authenticate(&rpc, session).await?;
    Ok((rpc, pushes))
}

async fn run(
    session: Arc<Session>,
    rpc_tx: watch::Sender<Option<Rpc>>,
    ev: mpsc::UnboundedSender<ConnEvent>,
) {
    let mut backoff = BACKOFF_MIN;
    loop {
        let _ = ev.send(ConnEvent::State(ConnState::Connecting));
        if let Ok((rpc, mut pushes)) = connect(&session).await {
            {
                backoff = BACKOFF_MIN;
                rpc_tx.send_replace(Some(rpc.clone()));
                let _ = ev.send(ConnEvent::State(ConnState::Connected));
                let mut tick = tokio::time::interval(PING_INTERVAL);
                tick.tick().await;
                loop {
                    tokio::select! {
                        p = pushes.recv() => match p {
                            Some(p) => if let Some(a) = chat::parse_push(&p) {
                                let _ = ev.send(ConnEvent::Activity(a));
                            },
                            None => break, // reader ended: connection is gone
                        },
                        _ = tick.tick() => if rpc.ping().await.is_err() { break },
                    }
                }
                rpc_tx.send_replace(None);
            }
        }
        if ev.is_closed() {
            return;
        }
        let _ = ev.send(ConnEvent::State(ConnState::Offline));
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}
