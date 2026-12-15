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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::client::TlsStream;

pub const CHAT_HOST: &str = "chat-1.core.keybaseapi.com";
pub const CHAT_PORT: u16 = 443;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);
pub const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// `rpc.DefaultMaxFrameLength`.
const MAX_FRAME: u64 = 100 * 1024 * 1024;
const CTYPE_GZIP: i64 = 1;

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

type Pending = Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>;

struct Inner {
    /// Encoded frames for the writer task: a write is never cut short by a cancelled caller.
    writer: mpsc::UnboundedSender<Vec<u8>>,
    pending: Pending,
    seq: AtomicU64,
    closed: AtomicBool,
}

/// A multiplexed RPC connection. Cheap to clone.
#[derive(Clone)]
pub struct Rpc(Arc<Inner>);

fn rpc_err(m: impl std::fmt::Display) -> Error {
    decode_err(format!("rpc: {m}"))
}

impl Rpc {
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
        let (rd, wr) = tokio::io::split(tls);
        let (wtx, wrx) = mpsc::unbounded_channel();
        let rpc = Rpc(Arc::new(Inner {
            writer: wtx,
            pending: Mutex::new(HashMap::new()),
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
                let why = err.map_or("connection closed".to_string(), |e| e.to_string());
                for (_, p) in inner.pending.lock().unwrap().drain() {
                    let _ = p.send(Err(rpc_err(&why)));
                }
            }
        });
        Ok((rpc, rx))
    }

    pub fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::SeqCst)
    }

    /// Call `method` with one argument struct; returns the result value or the server's status.
    pub async fn call(&self, method: &str, arg: Value, timeout: Duration) -> Result<Value> {
        if self.is_closed() {
            return Err(rpc_err("connection closed"));
        }
        let seq = self.0.seq.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.0.pending.lock().unwrap().insert(seq, tx);
        let frame = Value::Array(vec![
            0.into(),
            seq.into(),
            method.into(),
            Value::Array(vec![arg]),
        ]);
        write_frame(&self.0, &frame)?;
        let res = async { rx.await.map_err(|_| rpc_err("connection closed"))? };
        let out = tokio::time::timeout(timeout, res).await;
        self.0.pending.lock().unwrap().remove(&seq);
        out.map_err(|_| rpc_err(format!("{method} timed out")))?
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
        self.call("gregor.1.incoming.ping", Value::Map(vec![]), PING_TIMEOUT)
            .await
            .map(drop)
    }
}

/// Queue a frame for the writer task.
fn write_frame(inner: &Inner, v: &Value) -> Result<()> {
    let body = msgpack::encode(v);
    let mut buf = msgpack::encode(&Value::from(body.len() as u64));
    buf.extend_from_slice(&body);
    inner
        .writer
        .send(buf)
        .map_err(|_| rpc_err("connection closed"))
}

/// Owns the write half; on a write error the connection is marked closed.
async fn write_loop(
    mut w: WriteHalf<TlsStream<TcpStream>>,
    mut frames: mpsc::UnboundedReceiver<Vec<u8>>,
    inner: std::sync::Weak<Inner>,
) {
    while let Some(buf) = frames.recv().await {
        if let Err(e) = async { w.write_all(&buf).await?; w.flush().await }.await {
            crate::log_warn!("rpc connection write failed: io: {:?}", e.kind());
            if let Some(i) = inner.upgrade() {
                i.closed.store(true, Ordering::SeqCst);
                for (_, p) in i.pending.lock().unwrap().drain() {
                    let _ = p.send(Err(rpc_err("write failed")));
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
                if let Some(p) = inner.pending.lock().unwrap().remove(&seq) {
                    let _ = p.send(out);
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
