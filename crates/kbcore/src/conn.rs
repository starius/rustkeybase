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
    /// An inert connection for offline lifecycle tests; no task, DNS or socket is started.
    #[cfg(test)]
    pub(crate) fn disconnected_for_test() -> ChatConn {
        ChatConn { rpc: watch::channel(None).1, stop: std::sync::Mutex::new(None) }
    }

    #[cfg(test)]
    pub(crate) fn in_memory(rpc: Rpc) -> ChatConn {
        ChatConn { rpc: watch::channel(Some(rpc)).1, stop: std::sync::Mutex::new(None) }
    }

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

    /// A cheap readiness snapshot. Local scheduled-message polling must not start a
    /// connection or repeatedly wait for one while the account is offline.
    pub(crate) fn connected(&self) -> bool {
        self.rpc.borrow().as_ref().is_some_and(|rpc| !rpc.is_closed())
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
        match connect(&session).await {
            Err(e) => crate::log::failed(module_path!(), "chat server connection", &e),
            Ok((rpc, mut pushes)) => {
                crate::log_info!("chat server connected");
                backoff = BACKOFF_MIN;
                rpc_tx.send_replace(Some(rpc.clone()));
                let _ = ev.send(ConnEvent::State(ConnState::Connected));
                let mut tick = tokio::time::interval(PING_INTERVAL);
                tick.tick().await;
                loop {
                    tokio::select! {
                        p = pushes.recv() => match p {
                            Some(p) => for a in chat::parse_push_all(&p) {
                                let _ = ev.send(ConnEvent::Activity(a));
                            },
                            None => {
                            // reader ended: connection is gone
                            crate::log_warn!("chat server connection closed");
                            break;
                        }
                        },
                        _ = tick.tick() => if let Err(e) = rpc.ping().await {
                            crate::log::failed(module_path!(), "chat server ping", &e);
                            break;
                        },
                    }
                }
                rpc_tx.send_replace(None);
            }
        }
        if ev.is_closed() {
            return;
        }
        let _ = ev.send(ConnEvent::State(ConnState::Offline));
        crate::log_info!("offline; reconnecting in {} s", backoff.as_secs());
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}
