//! Framed msgpack-rpc over TLS (`go-framed-msgpack-rpc`), as spoken by the chat/gregor server.
//!
//! Frame: `msgpack_uint(len) || body`, body a msgpack array: Call `[0, seqid, method, [arg]]`,
//! Response `[1, seqid, error, result]`, Notify `[2, method, [arg]]`, Cancel `[3, seqid, method]`,
//! CallCompressed `[4, seqid, ctype, method, bin(compress(msgpack([arg])))]`; an optional trailing
//! element carries RPC tags. We send plain calls; the server's own calls (pushes) are answered with
//! an empty success and forwarded on a channel. Reconnecting is the caller's job: when the
//! connection dies every pending call fails and [`Rpc::is_closed`] turns true.

use crate::api::{API_CA_PEM, tls_config_with};
use crate::error::{ApiStatus, Error, Result, decode_err};
use crate::msgpack::{self, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

pub const CHAT_HOST: &str = "chat-1.core.keybaseapi.com";
pub const CHAT_PORT: u16 = 443;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);
pub const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// `rpc.DefaultMaxFrameLength`.
const MAX_FRAME: u64 = 100 * 1024 * 1024;
const CTYPE_GZIP: i64 = 1;
/// Concurrent client calls per connection. A slot also covers a queued write left by a
/// cancelled caller, so dropping calls cannot fill the writer queue without bound.
const MAX_CALLS: usize = 16;
/// A separate keepalive slot prevents slow application calls from forcing a reconnect just
/// because the ping cannot get admission within its shorter timeout.
const PING_METHOD: &str = "gregor.1.incoming.ping";

/// `libkb/ca.go` KBFSProdCA; Go trusts it together with the API CA for `*.core.keybaseapi.com`.
pub const KBFS_PROD_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIFkjCCA3qgAwIBAgIRALpii0WkmMIt0pcl7fLxvogwDQYJKoZIhvcNAQELBQAw
UTESMBAGCgmSJomT8ixkARkWAmlvMRwwGgYKCZImiZPyLGQBGRYMa2Jmcy5rZXli
YXNlMR0wGwYDVQQDDBRLZXliYXNlIEtCRlMgQ0EgcHJvZDAgFw0xNzA5MjYxNzA3
NDJaGA83MDE0MDYwMjE3MDc0MlowUTESMBAGCgmSJomT8ixkARkWAmlvMRwwGgYK
CZImiZPyLGQBGRYMa2Jmcy5rZXliYXNlMR0wGwYDVQQDDBRLZXliYXNlIEtCRlMg
Q0EgcHJvZDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALtjrV8B+9ly
JjyMBX3m+9O8UbotvW9OQrPbQwVUY4LG8UJEeFETjtrZlYH4MZM7QhltBgxhnPlt
elCFxquCZTo8TScDzc6GdWZrvewDWjQTWRvxmNX++3dq5U9mbY8NqONoMoA9V4ZF
HL2xKrOITum0dSYjAzxfx5ofvdlmZ9MXTSDRu04lB0b0i2k3MnOfGQW7fxUA11lS
O5b3QrTvae20Pzhb5psjKUiaHDGMzulVO+Lz1gdsotahgxe/NCWiGjdS3OcjRbAV
BqNu7K/4xbxb580P1MOE+HSrziF3RDUSuryCzP8YMMqRXIf4rjaFYFrpazKbMoqG
pFZ//935i1lUopmIuaAkQjz/8Y11hYkdvSqVTHH0kyX7/kbEm+yIkLzn3VzoSJ5X
EL07XmHNY46LXBeDtIs3+Fdg0ISSMeHuSVYsm/TFK1VOrsToj8mbA0mF96laNMP6
d8OPWIVCbMN48MuZCT22gZCyAeHO57vXdd0Lg456WCcYcm3rQAHP0xoiHDLGxpoF
Yawl4dpj3qEdV1XJH0LQE450FVSrwfwL2FcH2+/6GVBhPEeJQgCECVbOwCbp/BPW
85Q7GntStVQQH89CqJnZEa1hglMwhaWCxVGfFDsPpM8GCh+BfXuSpQTlvOojo518
VRHxlMduI42VZMhnmHw7G4WorhhRC6inAgMBAAGjYzBhMA8GA1UdEwEB/wQFMAMB
Af8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBRQmQ3lv6fySPlfpNjyUKG3wzh9
5jAfBgNVHSMEGDAWgBRQmQ3lv6fySPlfpNjyUKG3wzh95jANBgkqhkiG9w0BAQsF
AAOCAgEAEoOPz2/LQJZQId69QR5nedpoWZ7d7ob0tkM0/+S5fIgQCCsC31417pRD
QxFuPPnYh5XaEcdzWq3ECGMZZfSsDmfgJSgPwCOwtK6rXshKK+W66PK2/OGQD3Jx
QuBzBN1ZGT6saXg1pjhY1gdYCXuYiszXoYjpJZnp+sKegRB5BujEn9a1dnBCjVM3
BzXBB9PI34yc1+OJ6RusZtMa9fNgNAKJdMSTkCzVEU9qh3MhkqD/xEneUsZmdSDk
skv6/B1fpes0ctZM/JV99FrKDqq7eWnAlsF0e6GdnWL5MNOW0UupPK8edcDjr9op
cULw/+/2Hp60r50L1WWIcYEjrVmGIMpybrX1eqNilpJSjgrhX0ZqtiHh03+DcxXw
kZHxDQZf1bn+WwMxy0nb6YNBwcBXZEePb4S5KKy4V0T10YEDv7oOMrF6wIy/MxtU
wXHjIp+cd+lZkMngsGYZQExt9dq2BVmAncUiXj4ZAGQjpgSjaEuFkKDxEnRU908n
s+ljmQv1mMwPJqVyR+VIcwmAzhDSK1bwRpKgPjhkB10fBbiqPVllPuU40lSWCGEA
JB1KvwsOTY92T/h43MIeXWD2q1yzLtNmXp434uTUiZZwu2rFUYJTwagGp+z7d8TO
Zdjxkm8d4rsrfgqIWXdOQejJwYm8+LpRiOcUNpA47JR5l+HQAMQ=
-----END CERTIFICATE-----
";

/// A call the server made to us (e.g. `gregor.1.outgoing.broadcastMessage`), already answered.
#[derive(Debug, Clone)]
pub struct Push {
    pub method: String,
    /// The single argument (the generated arg struct; `[arg]` is unwrapped).
    pub arg: Value,
}

struct PendingReply {
    response: Option<oneshot::Sender<Result<Value>>>,
    _slot: Arc<OwnedSemaphorePermit>,
    sent: bool,
}

type Pending = Mutex<HashMap<u64, PendingReply>>;

struct Frame {
    body: Vec<u8>,
    /// Calls retain their slot until both the caller and writer have finished. Replies to
    /// server pushes use no slot, so a busy client never blocks their acknowledgement.
    call: Option<(u64, Arc<OwnedSemaphorePermit>)>,
}

struct Inner {
    /// Encoded frames for the writer task: a write is never cut short by a cancelled caller.
    writer: mpsc::UnboundedSender<Frame>,
    pending: Pending,
    calls: Arc<Semaphore>,
    pings: Arc<Semaphore>,
    seq: AtomicU64,
    closed: AtomicBool,
}

/// Cancellation drops the response sender and skips unsent calls. An abandoned sent call
/// retains its slot until the response or its original deadline, bounding server work even
/// when callers repeatedly cancel. A closed connection releases all remaining slots.
struct PendingCall<'a> {
    inner: &'a Arc<Inner>,
    seq: u64,
    deadline: tokio::time::Instant,
}

impl Drop for PendingCall<'_> {
    fn drop(&mut self) {
        let mut pending = self.inner.pending.lock().unwrap();
        let Some(p) = pending.get_mut(&self.seq) else {
            return;
        };
        p.response.take();
        if !p.sent {
            pending.remove(&self.seq);
            return;
        }
        // Only abandoned sent requests need a cleanup timer; successful calls leave none.
        let (weak, seq, deadline) = (Arc::downgrade(self.inner), self.seq, self.deadline);
        tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(inner) = weak.upgrade() {
                inner.pending.lock().unwrap().remove(&seq);
            }
        });
    }
}

/// A multiplexed RPC connection. Cheap to clone.
#[derive(Clone)]
pub struct Rpc(Arc<Inner>);

fn rpc_err(m: impl std::fmt::Display) -> Error {
    decode_err(format!("rpc: {m}"))
}

impl Rpc {
    #[cfg(test)]
    pub(crate) fn test_connection() -> (Rpc, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (rpc, _) = Self::from_stream(client);
        (rpc, server)
    }

    /// TCP + TLS (roots: API CA and KBFS prod CA only) to `host:port`, then start the reader task.
    pub async fn connect(host: &str, port: u16) -> Result<(Rpc, mpsc::UnboundedReceiver<Push>)> {
        let cfg = Arc::new(tls_config_with(&[API_CA_PEM, KBFS_PROD_CA_PEM])?);
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(rpc_err)?;
        let dial = async {
            let tcp = TcpStream::connect((host, port)).await?;
            tcp.set_nodelay(true)?;
            tokio_rustls::TlsConnector::from(cfg)
                .connect(name, tcp)
                .await
        };
        let tls = tokio::time::timeout(DIAL_TIMEOUT * 2, dial)
            .await
            .map_err(|_| rpc_err(format!("connect to {host}:{port} timed out")))??;
        Ok(Self::from_stream(tls))
    }

    /// Start the framing tasks after the authenticated TLS transport is established.
    /// Tests use an in-memory duplex stream through the same writer and response reader.
    fn from_stream(
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> (Rpc, mpsc::UnboundedReceiver<Push>) {
        let (rd, wr) = tokio::io::split(stream);
        let (wtx, wrx) = mpsc::unbounded_channel();
        let rpc = Rpc(Arc::new(Inner {
            writer: wtx,
            pending: Mutex::new(HashMap::new()),
            calls: Arc::new(Semaphore::new(MAX_CALLS)),
            pings: Arc::new(Semaphore::new(1)),
            seq: AtomicU64::new(1),
            closed: AtomicBool::new(false),
        }));
        let (tx, rx) = mpsc::unbounded_channel();
        let weak = Arc::downgrade(&rpc.0);
        tokio::spawn(write_loop(wr, wrx, weak.clone()));
        tokio::spawn(async move {
            let err = read_loop(rd, &weak, &tx).await.err();
            match &err {
                Some(e) => crate::log::failed(module_path!(), "rpc connection read", e),
                None => crate::log_info!("rpc connection closed by the server"),
            }
            if let Some(inner) = weak.upgrade() {
                inner.closed.store(true, Ordering::SeqCst);
                inner.calls.close();
                inner.pings.close();
                let why = err.map_or("connection closed".to_string(), |e| e.to_string());
                for (_, p) in inner.pending.lock().unwrap().drain() {
                    if let Some(response) = p.response {
                        let _ = response.send(Err(rpc_err(&why)));
                    }
                }
            }
        });
        (rpc, rx)
    }

    pub fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::SeqCst)
    }

    /// Call `method` with one argument struct; returns the result value or the server's status.
    /// `timeout` includes waiting for a concurrency slot and for the response.
    pub async fn call(&self, method: &str, arg: Value, timeout: Duration) -> Result<Value> {
        let deadline = tokio::time::Instant::now() + timeout;
        let call = async {
            let pool = if method == PING_METHOD {
                &self.0.pings
            } else {
                &self.0.calls
            };
            let slot = Arc::new(
                pool.clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| rpc_err("connection closed"))?,
            );
            if self.is_closed() {
                return Err(rpc_err("connection closed"));
            }
            let seq = self.0.seq.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = oneshot::channel();
            self.0.pending.lock().unwrap().insert(
                seq,
                PendingReply {
                    response: Some(tx),
                    _slot: slot.clone(),
                    sent: false,
                },
            );
            let _pending = PendingCall {
                inner: &self.0,
                seq,
                deadline,
            };
            let frame = Value::Array(vec![
                0.into(),
                seq.into(),
                method.into(),
                Value::Array(vec![arg]),
            ]);
            queue_frame(&self.0, &frame, Some((seq, slot)))?;
            rx.await.map_err(|_| rpc_err("connection closed"))?
        };
        tokio::time::timeout_at(deadline, call)
            .await
            .map_err(|_| rpc_err(format!("{method} timed out")))?
            .map_err(|e| match e {
                Error::Api { status, .. } => Error::Api {
                    endpoint: method.into(),
                    status,
                },
                e => e,
            })
    }

    /// `gregor.1.incoming.ping` (5 s timeout).
    pub async fn ping(&self) -> Result<()> {
        self.call(PING_METHOD, Value::Map(vec![]), PING_TIMEOUT)
            .await
            .map(drop)
    }
}

/// Queue a frame for the writer task.
fn write_frame(inner: &Inner, v: &Value) -> Result<()> {
    queue_frame(inner, v, None)
}

fn queue_frame(
    inner: &Inner,
    v: &Value,
    call: Option<(u64, Arc<OwnedSemaphorePermit>)>,
) -> Result<()> {
    let body = msgpack::encode(v);
    let mut buf = msgpack::encode(&Value::from(body.len() as u64));
    buf.extend_from_slice(&body);
    inner
        .writer
        .send(Frame { body: buf, call })
        .map_err(|_| rpc_err("connection closed"))
}

/// Owns the write half; on a write error the connection is marked closed.
async fn write_loop(
    mut w: impl AsyncWrite + Unpin,
    mut frames: mpsc::UnboundedReceiver<Frame>,
    inner: std::sync::Weak<Inner>,
) {
    while let Some(frame) = frames.recv().await {
        if let Some((seq, _)) = &frame.call {
            let Some(i) = inner.upgrade() else { return };
            let mut pending = i.pending.lock().unwrap();
            let Some(p) = pending.get_mut(seq) else {
                continue;
            };
            if p.response.is_none() {
                continue;
            }
            p.sent = true;
        }
        // A blocked socket must not retain queued call slots indefinitely. Close this
        // connection on a write timeout; ChatConn can then establish a fresh transport.
        let written = tokio::time::timeout(CALL_TIMEOUT, async {
            w.write_all(&frame.body).await?;
            w.flush().await
        })
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
        if let Err(e) = written {
            crate::log_warn!("rpc connection write failed: io: {:?}", e.kind());
            if let Some(i) = inner.upgrade() {
                i.closed.store(true, Ordering::SeqCst);
                i.calls.close();
                i.pings.close();
                for (_, p) in i.pending.lock().unwrap().drain() {
                    if let Some(response) = p.response {
                        let _ = response.send(Err(rpc_err("write failed")));
                    }
                }
            }
            return;
        }
    }
    let _ = w.shutdown().await;
}

/// Read the msgpack integer that prefixes a frame (Go decodes it into an int32; accept any width).
async fn read_len(r: &mut (impl AsyncRead + Unpin)) -> Result<u64> {
    let b = r.read_u8().await?;
    let n = match b {
        0x00..=0x7f => b as u64,
        0xcc | 0xd0 => r.read_u8().await? as u64,
        0xcd | 0xd1 => r.read_u16().await? as u64,
        0xce | 0xd2 => r.read_u32().await? as u64,
        0xcf | 0xd3 => r.read_u64().await?,
        _ => return Err(rpc_err(format!("bad frame length marker {b:#x}"))),
    };
    if n == 0 || n > MAX_FRAME {
        return Err(rpc_err(format!("bad frame length {n}")));
    }
    Ok(n)
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).expect("writing to a Vec cannot fail");
    e.finish().expect("writing to a Vec cannot fail")
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(MAX_FRAME)
        .read_to_end(&mut out)?;
    Ok(out)
}

/// The `[arg]` wrapper of calls and notifies.
fn unwrap_arg(v: Value) -> Value {
    match v {
        Value::Array(mut a) if a.len() == 1 => a.pop().unwrap(),
        v => v,
    }
}

/// A response error: `keybase1.Status` map, or a plain string.
fn status_err(v: &Value) -> Error {
    let status = match v {
        Value::String(s) => ApiStatus {
            code: -1,
            name: "ERROR".into(),
            desc: s.as_str().unwrap_or("").into(),
            http: 0,
        },
        v => ApiStatus {
            code: msgpack::get(v, "code")
                .and_then(Value::as_i64)
                .unwrap_or(-1),
            name: msgpack::get(v, "name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
            desc: msgpack::get(v, "desc")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
            http: 0,
        },
    };
    Error::Api {
        endpoint: String::new(),
        status,
    }
}

async fn read_loop(
    mut rd: impl AsyncRead + Unpin,
    inner: &std::sync::Weak<Inner>,
    pushes: &mpsc::UnboundedSender<Push>,
) -> Result<()> {
    loop {
        let len = read_len(&mut rd).await?;
        let mut body = vec![0; len as usize];
        rd.read_exact(&mut body).await?;
        let Value::Array(mut a) = msgpack::decode(&body)? else {
            return Err(rpc_err("frame is not an array"));
        };
        let Some(inner) = inner.upgrade() else {
            return Ok(());
        };
        let typ = a.first().and_then(Value::as_i64);
        let seq = a.get(1).and_then(Value::as_u64);
        match (typ, a.len()) {
            (Some(1), 4 | 5) => {
                let seq = seq.ok_or_else(|| rpc_err("bad response seqid"))?;
                let res = a.swap_remove(3);
                let out = if a[2].is_nil() || a[2].as_str() == Some("") {
                    Ok(res)
                } else {
                    Err(status_err(&a[2]))
                };
                if let Some(p) = inner.pending.lock().unwrap().remove(&seq)
                    && let Some(response) = p.response
                {
                    let _ = response.send(out);
                }
            }
            (Some(0), 4 | 5) => {
                let method = a[2].as_str().unwrap_or("").to_string();
                let arg = unwrap_arg(a.swap_remove(3));
                let reply = Value::Array(vec![
                    1.into(),
                    seq.unwrap_or(0).into(),
                    Value::Nil,
                    Value::Nil,
                ]);
                write_frame(&inner, &reply)?;
                let _ = pushes.send(Push { method, arg });
            }
            (Some(4), 5 | 6) => {
                let ctype = a[2].as_i64();
                let method = a[3].as_str().unwrap_or("").to_string();
                let (arg, res) = if ctype == Some(CTYPE_GZIP) {
                    let raw = msgpack::as_bytes(&a[4])?;
                    let arg = if raw.is_empty() {
                        Value::Nil
                    } else {
                        unwrap_arg(msgpack::decode(&gunzip(&raw)?)?)
                    };
                    (arg, msgpack::bin(gzip(&msgpack::encode(&Value::Nil))))
                } else if ctype == Some(0) {
                    (unwrap_arg(a.swap_remove(4)), Value::Nil)
                } else {
                    return Err(rpc_err(format!(
                        "unsupported compression {ctype:?} for {method}"
                    )));
                };
                let reply = Value::Array(vec![1.into(), seq.unwrap_or(0).into(), Value::Nil, res]);
                write_frame(&inner, &reply)?;
                let _ = pushes.send(Push { method, arg });
            }
            (Some(2), 3 | 4) => {
                let method = a[1].as_str().unwrap_or("").to_string();
                let _ = pushes.send(Push {
                    method,
                    arg: unwrap_arg(a.swap_remove(2)),
                });
            }
            (Some(3), _) => {} // cancel of a server call we already answered
            _ => {
                return Err(rpc_err(format!(
                    "unexpected message type {typ:?} of length {}",
                    a.len()
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn receive_call(server: &mut tokio::io::DuplexStream) -> (u64, String) {
        let len = read_len(server).await.unwrap();
        let mut body = vec![0; len as usize];
        server.read_exact(&mut body).await.unwrap();
        let frame = msgpack::decode(&body).unwrap();
        let a = frame.as_array().unwrap();
        assert_eq!(a[0].as_i64(), Some(0));
        (a[1].as_u64().unwrap(), a[2].as_str().unwrap().into())
    }

    async fn respond(server: &mut tokio::io::DuplexStream, seq: u64) {
        let body = msgpack::encode(&Value::Array(vec![
            1.into(),
            seq.into(),
            Value::Nil,
            Value::from("ok"),
        ]));
        let mut frame = msgpack::encode(&Value::from(body.len() as u64));
        frame.extend(body);
        server.write_all(&frame).await.unwrap();
    }

    async fn idle(rpc: &Rpc) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while rpc.0.calls.available_permits() != MAX_CALLS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(rpc.0.pending.lock().unwrap().is_empty());
        assert_eq!(rpc.0.pings.available_permits(), 1);
    }

    #[tokio::test]
    async fn call_limit_includes_waiting_deadlines_and_releases_after_response() {
        let (rpc, mut server) = Rpc::test_connection();
        let mut calls = Vec::new();
        let mut seqs = Vec::new();
        for _ in 0..MAX_CALLS {
            let rpc = rpc.clone();
            calls.push(tokio::spawn(async move {
                rpc.call("held", Value::Nil, Duration::from_secs(5)).await
            }));
            seqs.push(receive_call(&mut server).await.0);
        }
        // Keepalives still get a bounded, reserved lane while application calls are full.
        let ping = {
            let rpc = rpc.clone();
            tokio::spawn(async move { rpc.ping().await })
        };
        let (seq, method) = receive_call(&mut server).await;
        assert_eq!(method, PING_METHOD);
        respond(&mut server, seq).await;
        assert!(ping.await.unwrap().is_ok());
        // A call waiting for capacity must time out without becoming server work.
        assert!(
            rpc.call("expired", Value::Nil, Duration::from_millis(20))
                .await
                .is_err()
        );
        assert_eq!(rpc.0.pending.lock().unwrap().len(), MAX_CALLS);
        respond(&mut server, seqs[0]).await;
        assert_eq!(calls.remove(0).await.unwrap().unwrap().as_str(), Some("ok"));

        let replacement = {
            let rpc = rpc.clone();
            tokio::spawn(async move {
                rpc.call("replacement", Value::Nil, Duration::from_secs(5))
                    .await
            })
        };
        let (seq, method) = receive_call(&mut server).await;
        assert_eq!(method, "replacement", "the expired call was never queued");
        respond(&mut server, seq).await;
        assert!(replacement.await.unwrap().is_ok());
        for seq in seqs.into_iter().skip(1) {
            respond(&mut server, seq).await;
        }
        for call in calls {
            assert!(call.await.unwrap().is_ok());
        }
        idle(&rpc).await;
    }

    #[tokio::test]
    async fn cancelled_sent_call_retains_capacity_until_response() {
        let (rpc, mut server) = Rpc::test_connection();
        let call = {
            let rpc = rpc.clone();
            tokio::spawn(async move {
                rpc.call("cancelled", Value::Nil, Duration::from_secs(5))
                    .await
            })
        };
        let (seq, _) = receive_call(&mut server).await;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert_eq!(rpc.0.calls.available_permits(), MAX_CALLS - 1);
        assert!(rpc.0.pending.lock().unwrap()[&seq].response.is_none());
        respond(&mut server, seq).await;
        idle(&rpc).await;
    }

    #[tokio::test]
    async fn abandoned_call_capacity_expires_and_closed_connection_wakes_waiters() {
        let (rpc, mut server) = Rpc::test_connection();
        let call = {
            let rpc = rpc.clone();
            tokio::spawn(async move {
                rpc.call("abandoned", Value::Nil, Duration::from_millis(100))
                    .await
            })
        };
        receive_call(&mut server).await;
        call.abort();
        let _ = call.await;
        idle(&rpc).await;

        let held = rpc.0.calls.acquire_many(MAX_CALLS as u32).await.unwrap();
        let waiting = {
            let rpc = rpc.clone();
            tokio::spawn(async move {
                rpc.call("waiting", Value::Nil, Duration::from_secs(5))
                    .await
            })
        };
        drop(server);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), waiting)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        drop(held);
        idle(&rpc).await;
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_writer_times_out_closes_connection_and_wakes_waiters() {
        // Keep the peer open but stop consuming its one-byte buffer: the writer must
        // time out independently of either a response or the longer call deadline.
        let (client, mut server) = tokio::io::duplex(1);
        let (rpc, _pushes) = Rpc::from_stream(client);
        let started = tokio::time::Instant::now();
        let call = {
            let rpc = rpc.clone();
            tokio::spawn(async move {
                rpc.call("blocked", Value::Nil, CALL_TIMEOUT * 3).await
            })
        };
        server.read_u8().await.unwrap();
        assert!(!rpc.is_closed());
        let held = rpc.0.calls.acquire_many((MAX_CALLS - 1) as u32).await.unwrap();
        let waiting = {
            let rpc = rpc.clone();
            tokio::spawn(async move {
                rpc.call("waiting", Value::Nil, CALL_TIMEOUT * 3).await
            })
        };
        tokio::task::yield_now().await;
        tokio::time::advance(CALL_TIMEOUT).await;
        assert!(call.await.unwrap().is_err());
        assert!(waiting.await.unwrap().is_err());
        assert_eq!(tokio::time::Instant::now() - started, CALL_TIMEOUT);
        assert!(rpc.is_closed());
        assert!(rpc.0.pending.lock().unwrap().is_empty());
        drop(held);
        idle(&rpc).await;
    }

    #[tokio::test]
    async fn cancelled_queued_call_keeps_its_slot_until_writer_drops_it() {
        let (writer, mut frames) = mpsc::unbounded_channel();
        let rpc = Rpc(Arc::new(Inner {
            writer,
            pending: Mutex::new(HashMap::new()),
            calls: Arc::new(Semaphore::new(MAX_CALLS)),
            pings: Arc::new(Semaphore::new(1)),
            seq: AtomicU64::new(1),
            closed: AtomicBool::new(false),
        }));
        let call = {
            let rpc = rpc.clone();
            tokio::spawn(
                async move { rpc.call("queued", Value::Nil, Duration::from_secs(5)).await },
            )
        };
        let frame = frames.recv().await.unwrap();
        call.abort();
        let _ = call.await;
        assert!(rpc.0.pending.lock().unwrap().is_empty());
        assert_eq!(rpc.0.calls.available_permits(), MAX_CALLS - 1);
        drop(frame);
        idle(&rpc).await;
        // A failed enqueue must also leave no stale pending response or permit.
        drop(frames);
        assert!(
            rpc.call("closed", Value::Nil, Duration::from_secs(1))
                .await
                .is_err()
        );
        idle(&rpc).await;
    }

    #[tokio::test]
    async fn frame_lengths() {
        for (bytes, n) in [
            (&[0x05][..], 5),
            (&[0xcc, 0xff][..], 255),
            (&[0xcd, 0x01, 0x00][..], 256),
        ] {
            assert_eq!(read_len(&mut &bytes[..]).await.unwrap(), n);
        }
        assert!(read_len(&mut &[0x00][..]).await.is_err());
        assert!(
            read_len(&mut &[0xce, 0x7f, 0xff, 0xff, 0xff][..])
                .await
                .is_err()
        );
        assert!(read_len(&mut &[0xa1][..]).await.is_err());
    }

    #[test]
    fn gzip_roundtrip_and_status() {
        assert_eq!(gunzip(&gzip(b"hello")).unwrap(), b"hello");
        let st = msgpack::map([
            ("code", Value::from(202)),
            ("name", "BAD_SESSION".into()),
            ("desc", "x".into()),
        ]);
        assert!(matches!(status_err(&st), Error::Api { status, .. } if status.code == 202));
        assert_eq!(
            unwrap_arg(Value::Array(vec![Value::Map(vec![])])),
            Value::Map(vec![])
        );
    }
}
