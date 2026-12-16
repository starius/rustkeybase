//! Device-to-device provisioning (kex2, docs/protocol/kex2.md): the secret phrase, the encrypted
//! message channel bounced off the API server, and the framed msgpack-rpc spoken over it.
//! The new-device side is in [`provisionee`], the existing device's side in [`provisioner`].

pub mod provisionee;
pub mod provisioner;

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{random_bytes, secretbox_open, secretbox_seal};
use crate::error::{Error, Result, decode_err};
use crate::msgpack::{self, Value, bin};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

fn kex_err(m: impl std::fmt::Display) -> Error {
    Error::Login(m.to_string())
}

// ---------------------------------------------------------------------------------------------
// Phrase and secret (libkb/kex2_secret.go)

/// The shared 32-byte secret both ends key the channel with.
pub type Secret = Zeroizing<[u8; 32]>;

/// `kexPhraseVersion`: the extra word marking a phrase made for a phone (cheaper scrypt).
const MOBILE_WORD: &str = "four";
/// Words for 88 bits (`Kex2PhraseEntropy`), and for 99 bits (`Kex2PhraseEntropy2`).
const WORDS_V1: usize = 8;
const WORDS_V2: usize = 9;
/// What the official client says about a phrase that is not one (`MakeCheckKex2SecretPhrase`).
pub const BAD_PHRASE: &str = "Wrong secret phrase. Please try again.";

/// `Kex2SecretType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretType {
    /// 8 words, scrypt N=2^17, no salt.
    V1Desktop,
    /// 8 words + "four", scrypt N=2^10, no salt.
    V1Mobile,
    /// 9 words, scrypt N=2^10, salted with the uid.
    V2,
}

impl SecretType {
    /// The type we generate (`deviceWithType`, `DeviceAdd.Run`): the light one if a phone is
    /// involved.
    pub fn for_devices(phone_involved: bool) -> SecretType {
        if phone_involved {
            SecretType::V1Mobile
        } else {
            SecretType::V1Desktop
        }
    }
}

/// The BIP-0039 English word list (`libkb/secwords.go`).
pub fn words() -> &'static [&'static str] {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| include_str!("secwords.txt").lines().collect())
}

fn is_word(w: &str) -> bool {
    words().binary_search(&w).is_ok()
}

/// A uniformly random word (rejection sampling over 11 bits).
pub(crate) fn random_word() -> &'static str {
    let list = words();
    loop {
        let b = random_bytes::<2>();
        let i = (u16::from_le_bytes(b) & 0x0fff) as usize;
        if i < list.len() {
            return list[i];
        }
    }
}

/// A fresh phrase of type `t` (`NewKex2SecretFromTypeAndUID`).
pub fn generate_phrase(t: SecretType) -> Zeroizing<String> {
    let n = if t == SecretType::V2 { WORDS_V2 } else { WORDS_V1 };
    let mut p = Zeroizing::new(String::new());
    for i in 0..n {
        if i > 0 {
            p.push(' ');
        }
        p.push_str(random_word());
    }
    if t == SecretType::V1Mobile {
        p.push(' ');
        p.push_str(MOBILE_WORD);
    }
    p
}

/// Normalize a typed phrase: lowercase, single spaces.
pub fn normalize_phrase(s: &str) -> Zeroizing<String> {
    let lower = Zeroizing::new(s.to_lowercase());
    Zeroizing::new(lower.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The type of a (normalized) phrase, which must consist of list words (`kex2TypeFromPhrase`
/// and `validPhrase`). Errors carry [`BAD_PHRASE`].
pub fn phrase_type(phrase: &str) -> Result<SecretType> {
    let words: Vec<&str> = phrase.split(' ').collect();
    let (t, body) = match words.len() {
        WORDS_V1 => (SecretType::V1Desktop, &words[..]),
        WORDS_V2 if words[WORDS_V2 - 1] == MOBILE_WORD => {
            (SecretType::V1Mobile, &words[..WORDS_V1])
        }
        WORDS_V2 => (SecretType::V2, &words[..]),
        _ => return Err(kex_err(BAD_PHRASE)),
    };
    if !body.iter().all(|w| is_word(w)) {
        return Err(kex_err(BAD_PHRASE));
    }
    Ok(t)
}

/// `scrypt(phrase, salt, N, 8, 1, 32)` for type `t` (blocking: up to 128 MiB and a second or so).
pub fn derive_secret(phrase: &str, t: SecretType, uid: &str) -> Result<Secret> {
    let (log_n, salt) = match t {
        SecretType::V1Desktop => (17, Vec::new()),
        SecretType::V1Mobile => (10, Vec::new()),
        SecretType::V2 => (
            10,
            hex::decode(uid)
                .ok()
                .filter(|b| b.len() == 16)
                .ok_or_else(|| kex_err("bad uid"))?,
        ),
    };
    let params = scrypt::Params::new(log_n, 8, 1, 32).map_err(kex_err)?;
    let mut out = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(phrase.as_bytes(), &salt, &params, out.as_mut()).map_err(kex_err)?;
    Ok(out)
}

/// [`phrase_type`] then [`derive_secret`], off the async threads.
pub async fn secret_from_phrase(phrase: &str, uid: &str) -> Result<Secret> {
    let phrase = normalize_phrase(phrase);
    let t = phrase_type(&phrase)?;
    let uid = uid.to_string();
    tokio::task::spawn_blocking(move || derive_secret(&phrase, t, &uid))
        .await
        .map_err(|e| kex_err(format!("key derivation task: {e}")))?
}

/// `HMAC-SHA256(secret, "Kex v2 Session ID")`.
pub fn session_id(secret: &[u8; 32]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("any key length");
    m.update(b"Kex v2 Session ID");
    m.finalize().into_bytes().into()
}

// ---------------------------------------------------------------------------------------------
// Message router (libkb/kex2_router.go)

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Where kex2 messages are bounced (the API server; a pair of queues in tests).
pub trait Router: Send + Sync {
    fn post(&self, session: [u8; 32], sender: [u8; 16], seqno: u32, msg: Vec<u8>) -> BoxFut<'_, ()>;
    /// The other side's messages with seqno >= `low`, waiting up to `poll` for some.
    fn get(
        &self,
        session: [u8; 32],
        receiver: [u8; 16],
        low: u32,
        poll: Duration,
    ) -> BoxFut<'_, Vec<Vec<u8>>>;
}

/// `HTTPPollMaximum`.
const MAX_POLL: Duration = Duration::from_secs(5);

/// The API server's `kex2/send` / `kex2/receive` (no session).
pub struct ApiRouter(pub Api);

/// Attempts per call on network errors (Go: 5 retries, `kexAPITimeout`).
const ATTEMPTS: usize = 5;

/// Run `f` until it succeeds, the server answers with an error status, or [`ATTEMPTS`] network
/// failures (`kex2/send` is idempotent per seqno, `kex2/receive` is a read).
async fn retrying<T, F: Future<Output = Result<T>>>(mut f: impl FnMut() -> F) -> Result<T> {
    let mut i = 0;
    loop {
        match f().await {
            Err(Error::Http { .. }) if i + 1 < ATTEMPTS => {
                i += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            // The URL would carry the session id: leave it out of the message.
            Err(Error::Http { endpoint, source }) => {
                return Err(kex_err(format!(
                    "network error talking to the server ({endpoint}): {}",
                    source.without_url()
                )));
            }
            r => return r,
        }
    }
}

impl Router for ApiRouter {
    fn post(&self, session: [u8; 32], sender: [u8; 16], seqno: u32, msg: Vec<u8>) -> BoxFut<'_, ()> {
        Box::pin(async move {
            let (i, s, n) = (hex::encode(session), hex::encode(sender), seqno.to_string());
            let m = base64::engine::general_purpose::STANDARD.encode(msg);
            let args = [("I", i.as_str()), ("sender", &s), ("seqno", &n), ("msg", &m)];
            retrying(|| self.0.post_form("kex2/send", &args, Auth::None, &[SC_OK]))
                .await
                .map(drop)
        })
    }

    fn get(
        &self,
        session: [u8; 32],
        receiver: [u8; 16],
        low: u32,
        poll: Duration,
    ) -> BoxFut<'_, Vec<Vec<u8>>> {
        Box::pin(async move {
            let poll = poll.min(MAX_POLL);
            let (i, r, l) = (hex::encode(session), hex::encode(receiver), low.to_string());
            let p = poll.as_millis().to_string();
            let args = [("I", i.as_str()), ("receiver", &r), ("low", &l), ("poll", &p)];
            let v = retrying(|| self.0.get_json("kex2/receive", &args, Auth::None, &[SC_OK])).await?;
            v["msgs"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|m| {
                    let s = m["msg"].as_str().ok_or_else(|| decode_err("kex2 msg"))?;
                    base64::engine::general_purpose::STANDARD
                        .decode(s)
                        .map_err(|e| decode_err(format!("kex2 msg: {e}")))
                })
                .collect()
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Conn (kex2/transport.go)

/// One end of a kex2 session: secretbox-sealed, sequenced messages through a [`Router`],
/// read as a byte stream.
pub struct Conn {
    router: Arc<dyn Router>,
    secret: Secret,
    session: [u8; 32],
    device: [u8; 16],
    read_seqno: u32,
    write_seqno: u32,
    buf: VecDeque<u8>,
    eof: bool,
}

impl Conn {
    pub fn new(router: Arc<dyn Router>, secret: Secret, device: [u8; 16]) -> Conn {
        Conn {
            session: session_id(&secret),
            router,
            secret,
            device,
            read_seqno: 0,
            write_seqno: 0,
            buf: VecDeque::new(),
            eof: false,
        }
    }

    /// `encryptOutgoingMessage`.
    fn seal(&self, seqno: u32, payload: &[u8]) -> Vec<u8> {
        let inner = Value::Array(vec![
            bin(self.device.to_vec()),
            bin(self.session.to_vec()),
            Value::from(seqno),
            bin(payload.to_vec()),
        ]);
        let inner = Zeroizing::new(msgpack::encode(&inner));
        let nonce = random_bytes::<24>();
        msgpack::encode(&Value::Array(vec![
            bin(self.device.to_vec()),
            bin(self.session.to_vec()),
            Value::from(seqno),
            bin(nonce.to_vec()),
            bin(secretbox_seal(&self.secret, &nonce, &inner)),
        ]))
    }

    /// `decryptIncomingMessage`: the payload of the next message in sequence.
    fn open(&mut self, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let bad = |m: &str| kex_err(format!("kex2 channel: {m}"));
        let outer = msgpack::decode(msg)?;
        let o = outer
            .as_array()
            .filter(|a| a.len() == 5)
            .ok_or_else(|| bad("bad message"))?;
        let nonce: [u8; 24] = msgpack::as_array(&o[3])?;
        let ct = msgpack::as_bytes(&o[4])?;
        let plain = secretbox_open(&self.secret, &nonce, &ct).map_err(|_| bad("decryption failed"))?;
        let inner = msgpack::decode(&plain)?;
        let i = inner
            .as_array()
            .filter(|a| a.len() == 4)
            .ok_or_else(|| bad("bad message"))?;
        let field = |a: &[Value], k: usize| msgpack::as_bytes(&a[k]);
        if field(o, 0)? != field(i, 0)?
            || field(o, 1)? != field(i, 1)?
            || o[2].as_u64() != i[2].as_u64()
        {
            return Err(bad("bad metadata"));
        }
        if field(i, 1)? != self.session {
            return Err(bad("message for another session"));
        }
        if field(i, 0)? == self.device {
            return Err(bad("got our own message back"));
        }
        let seqno = i[2].as_u64().ok_or_else(|| bad("bad seqno"))?;
        if seqno != u64::from(self.read_seqno) + 1 {
            return Err(bad("out-of-order message"));
        }
        self.read_seqno += 1;
        Ok(Zeroizing::new(msgpack::as_bytes(&i[3])?))
    }

    /// Send `payload` as one message (an empty one means EOF: see [`Conn::close`]).
    pub async fn write(&mut self, payload: &[u8]) -> Result<()> {
        self.write_seqno += 1;
        let msg = self.seal(self.write_seqno, payload);
        self.router
            .post(self.session, self.device, self.write_seqno, msg)
            .await
    }

    /// Tell the other side we are done (an empty message); errors are ignored.
    pub async fn close(&mut self) {
        let _ = self.write(&[]).await;
    }

    /// Wait (one poll, at most until `deadline`) for more data. Returns false on timeout.
    async fn fill(&mut self, deadline: Instant) -> Result<bool> {
        if self.eof {
            return Err(kex_err("the other device closed the connection"));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        let msgs = self
            .router
            .get(self.session, self.device, self.read_seqno + 1, left.min(MAX_POLL))
            .await?;
        for m in msgs {
            let p = self.open(&m)?;
            if p.is_empty() {
                self.eof = true;
                break;
            }
            self.buf.extend(p.iter());
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------------------------
// Framed msgpack-rpc over a Conn

/// The calls we serve and send.
pub const HELLO2: &str = "keybase.1.Kex2Provisionee2.hello2";
pub const DID_COUNTER_SIGN2: &str = "keybase.1.Kex2Provisionee2.didCounterSign2";
pub const KEX_START: &str = "keybase.1.Kex2Provisioner.kexStart";
const MAX_FRAME: u64 = 1024 * 1024;

/// A call from the other device.
#[derive(Debug)]
pub struct Call {
    pub seqid: u64,
    pub method: String,
    /// The single argument (`[arg]` unwrapped).
    pub arg: Value,
}

/// One RPC message from the other device.
#[derive(Debug)]
enum Msg {
    Call(Call),
    /// The answer to our call `seqid`: its result, or the other side's error text.
    Response(u64, std::result::Result<Value, String>),
    Notify(String),
}

/// The text of an RPC error: a string, or a status map with `desc` (`libkb.WrapError`).
fn error_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.as_str().unwrap_or("error").to_string(),
        v => msgpack::get(v, "desc")
            .and_then(Value::as_str)
            .unwrap_or("the other device reported an error")
            .to_string(),
    }
}

fn parse_msg(v: Value) -> Result<Option<Msg>> {
    let a = v.as_array().ok_or_else(|| decode_err("kex2 rpc message"))?;
    Ok(match a.first().and_then(Value::as_u64) {
        Some(0) if a.len() >= 4 => {
            let arg = match a[3].as_array() {
                Some(args) if args.len() == 1 => args[0].clone(),
                _ => return Err(decode_err("kex2 rpc call args")),
            };
            Some(Msg::Call(Call {
                seqid: a[1].as_u64().ok_or_else(|| decode_err("kex2 rpc seqid"))?,
                method: a[2]
                    .as_str()
                    .ok_or_else(|| decode_err("kex2 rpc method"))?
                    .to_string(),
                arg,
            }))
        }
        Some(1) if a.len() >= 4 => {
            let seqid = a[1].as_u64().ok_or_else(|| decode_err("kex2 rpc seqid"))?;
            let r = if a[2].is_nil() {
                Ok(a[3].clone())
            } else {
                Err(error_text(&a[2]))
            };
            Some(Msg::Response(seqid, r))
        }
        Some(2) if a.len() >= 2 => Some(Msg::Notify(
            a[1].as_str()
                .ok_or_else(|| decode_err("kex2 rpc method"))?
                .to_string(),
        )),
        _ => None,
    })
}

/// `msgpack(len) || body`.
fn frame(body: &Value) -> Vec<u8> {
    let b = msgpack::encode(body);
    let mut out = msgpack::encode(&Value::from(b.len() as u64));
    out.extend(b);
    out
}

/// The next complete frame in `buf`, if there is one.
fn take_frame(buf: &mut VecDeque<u8>) -> Result<Option<Value>> {
    let bytes = buf.make_contiguous();
    let mut cur: &[u8] = bytes;
    let len = match rmpv::decode::read_value(&mut cur) {
        Ok(v) => v.as_u64().ok_or_else(|| decode_err("kex2 frame length"))?,
        Err(_) if bytes.len() < 9 => return Ok(None),
        Err(e) => return Err(decode_err(format!("kex2 frame length: {e}"))),
    };
    if len > MAX_FRAME {
        return Err(decode_err("kex2 frame too long"));
    }
    let head = bytes.len() - cur.len();
    if cur.len() < len as usize {
        return Ok(None);
    }
    let body = msgpack::decode(&cur[..len as usize])?;
    buf.drain(..head + len as usize);
    Ok(Some(body))
}

/// A kex2 connection carrying RPC frames. The provisionee serves calls and sends the
/// `kexStart` notification; the provisioner serves `kexStart` and makes the calls.
pub struct Channel {
    conn: Conn,
    /// The seqid of our last call.
    seqid: u64,
}

impl Channel {
    fn new(router: Arc<dyn Router>, secret: Secret, device: [u8; 16]) -> Channel {
        Channel {
            conn: Conn::new(router, secret, device),
            seqid: 0,
        }
    }

    /// The next RPC message, waiting until `deadline`.
    async fn next_msg(&mut self, deadline: Instant) -> Result<Msg> {
        loop {
            while let Some(v) = take_frame(&mut self.conn.buf)? {
                if let Some(m) = parse_msg(v)? {
                    return Ok(m);
                }
            }
            if !self.conn.fill(deadline).await? {
                return Err(kex_err("timed out waiting for the other device"));
            }
        }
    }

    /// Wait for the next call (responses and notifications from the other side are ignored).
    pub async fn next_call(&mut self, deadline: Instant) -> Result<Call> {
        loop {
            if let Msg::Call(c) = self.next_msg(deadline).await? {
                return Ok(c);
            }
        }
    }

    /// Call `method` on the other device and wait (until `deadline`) for its answer: `Ok(Err)`
    /// carries the error it reported. Calls from it meanwhile are refused.
    pub async fn call(
        &mut self,
        method: &str,
        arg: Value,
        deadline: Instant,
    ) -> Result<std::result::Result<Value, String>> {
        self.seqid += 1;
        let seqid = self.seqid;
        let body = Value::Array(vec![
            Value::from(0),
            Value::from(seqid),
            Value::from(method),
            Value::Array(vec![arg]),
        ]);
        self.conn.write(&frame(&body)).await?;
        loop {
            match self.next_msg(deadline).await? {
                Msg::Response(id, r) if id == seqid => return Ok(r),
                Msg::Call(c) => {
                    let e = format!("unexpected call {}", c.method);
                    self.reply(c.seqid, Err(e)).await?;
                }
                _ => {}
            }
        }
    }

    /// Answer call `seqid` (`Err` becomes the error string).
    pub async fn reply(&mut self, seqid: u64, r: std::result::Result<Value, String>) -> Result<()> {
        let (err, res) = match r {
            Ok(v) => (Value::Nil, v),
            Err(e) => (Value::from(e), Value::Nil),
        };
        let body = Value::Array(vec![Value::from(1), Value::from(seqid), err, res]);
        self.conn.write(&frame(&body)).await
    }

    async fn notify(&mut self, method: &str, arg: Value) -> Result<()> {
        let body = Value::Array(vec![
            Value::from(2),
            Value::from(method),
            Value::Array(vec![arg]),
        ]);
        self.conn.write(&frame(&body)).await
    }

    pub async fn close(&mut self) {
        self.conn.close().await
    }

    /// `RunProvisionee`'s connection set-up: listen on our own secret until the other device
    /// calls us on it, or until a secret typed here (the other device's phrase) arrives on
    /// `typed`; then switch to that one and tell the provisioner with `kexStart`. Returns the
    /// channel and the first call made on it.
    pub async fn accept(
        router: Arc<dyn Router>,
        device: [u8; 16],
        own: Secret,
        typed: &mut mpsc::Receiver<Secret>,
        deadline: Instant,
    ) -> Result<(Channel, Call)> {
        let mut ch = Channel::new(router.clone(), own, device);
        let mut typed_open = true;
        loop {
            tokio::select! {
                c = ch.next_call(deadline) => return Ok((ch, c?)),
                s = typed.recv(), if typed_open => match s {
                    Some(s) => {
                        ch.close().await;
                        let mut theirs = Channel::new(router, s, device);
                        theirs.notify(KEX_START, Value::Map(vec![])).await?;
                        let c = theirs.next_call(deadline).await?;
                        return Ok((theirs, c));
                    }
                    None => typed_open = false,
                },
            }
        }
    }
}

impl Channel {
    /// `pickFirstConnection` (the provisioner's set-up): serve `kexStart` on our own secret
    /// until the other device sends it there (it typed our phrase), or until the other device's
    /// phrase typed here arrives on `typed`: then use a connection on that secret (the other
    /// device listens there). Returns the channel to call `hello2` on.
    pub async fn connect(
        router: Arc<dyn Router>,
        device: [u8; 16],
        own: Secret,
        typed: &mut mpsc::Receiver<Secret>,
        deadline: Instant,
    ) -> Result<Channel> {
        let mut ch = Channel::new(router.clone(), own, device);
        let mut typed_open = true;
        loop {
            tokio::select! {
                m = ch.next_msg(deadline) => match m? {
                    Msg::Notify(n) if n == KEX_START => return Ok(ch),
                    Msg::Call(c) => {
                        let e = format!("unexpected call {}", c.method);
                        ch.reply(c.seqid, Err(e)).await?;
                    }
                    _ => {}
                },
                s = typed.recv(), if typed_open => match s {
                    Some(s) => {
                        ch.close().await;
                        return Ok(Channel::new(router, s, device));
                    }
                    None => typed_open = false,
                },
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// A posted message: sender, seqno, bytes.
    type Posted = ([u8; 16], u32, Vec<u8>);

    /// An in-memory server: per session, the posted messages.
    #[derive(Default)]
    pub(crate) struct MemRouter {
        q: Mutex<HashMap<[u8; 32], Vec<Posted>>>,
    }

    impl Router for MemRouter {
        fn post(&self, s: [u8; 32], sender: [u8; 16], seqno: u32, msg: Vec<u8>) -> BoxFut<'_, ()> {
            self.q.lock().unwrap().entry(s).or_default().push((sender, seqno, msg));
            Box::pin(async { Ok(()) })
        }
        fn get(&self, s: [u8; 32], r: [u8; 16], low: u32, poll: Duration) -> BoxFut<'_, Vec<Vec<u8>>> {
            Box::pin(async move {
                let end = Instant::now() + poll;
                loop {
                    let v: Vec<Vec<u8>> = self
                        .q
                        .lock()
                        .unwrap()
                        .get(&s)
                        .into_iter()
                        .flatten()
                        .filter(|(snd, n, _)| *snd != r && *n >= low)
                        .map(|(_, _, m)| m.clone())
                        .collect();
                    if !v.is_empty() || Instant::now() >= end {
                        return Ok(v);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        }
    }

    #[test]
    fn word_list_and_phrases() {
        let w = words();
        assert_eq!(w.len(), 2048);
        assert!(w.windows(2).all(|p| p[0] < p[1]), "sorted, for binary search");
        assert_eq!((w[0], w[2047]), ("abandon", "zoo"));
        let p = generate_phrase(SecretType::V1Desktop);
        assert_eq!(p.split(' ').count(), 8);
        assert_eq!(phrase_type(&p).unwrap(), SecretType::V1Desktop);
        let p = generate_phrase(SecretType::V1Mobile);
        assert!(p.ends_with(" four") && p.split(' ').count() == 9);
        assert_eq!(phrase_type(&p).unwrap(), SecretType::V1Mobile);
        assert_eq!(phrase_type(&generate_phrase(SecretType::V2)).unwrap(), SecretType::V2);
        assert!(phrase_type("abandon ability able about above absent absorb").is_err());
        assert!(phrase_type("abandon ability able about above absent absorb xyzzy").is_err());
        assert_eq!(
            *normalize_phrase("  Abandon\tability  able about above absent absorb abstract "),
            "abandon ability able about above absent absorb abstract"
        );
    }

    /// Secrets and the session id as `libkb.newKex2SecretFromTypeUIDAndPhrase` and `kex2.NewConn`
    /// compute them (vectors from an independent implementation: Python's hashlib scrypt/hmac).
    #[test]
    fn secrets_match_go() {
        let uid = "f2eddf4cd8f2c3c4b2d8a7c8fac3d519";
        let phrase = "abandon ability able about above absent absorb abstract";
        let d = derive_secret(phrase, SecretType::V1Desktop, uid).unwrap();
        let m = derive_secret(&format!("{phrase} four"), SecretType::V1Mobile, uid).unwrap();
        let v2 = derive_secret(&format!("{phrase} zoo"), SecretType::V2, uid).unwrap();
        assert_eq!(hex::encode(*d), GO_DESKTOP);
        assert_eq!(hex::encode(*m), GO_MOBILE);
        assert_eq!(hex::encode(*v2), GO_V2);
        assert_eq!(hex::encode(session_id(&d)), GO_SESSION);
    }
    const GO_DESKTOP: &str = "4bd512553537408f04f69392cf8511a66050cacc9c1a3c144153bf46152e492c";
    const GO_MOBILE: &str = "8ad9c6c6e30d92548ac59ae7332fdc52094c50c6ea457041289665a902f806e4";
    const GO_V2: &str = "19bd85cc799bd2552f46f71606e3c5743861e6105bc480d62913fa83087ccb97";
    const GO_SESSION: &str = "8c94eda664d7866e8f506ba2971884f83d43953884f12d3b53efe1b237e263f1";

    #[test]
    fn frames_split_and_joined() {
        let body = Value::Array(vec![Value::from(0), Value::from(7), Value::from("m"), Value::Array(vec![Value::Nil])]);
        let f = frame(&body);
        let mut buf: VecDeque<u8> = f[..3].iter().copied().collect();
        assert!(take_frame(&mut buf).unwrap().is_none());
        buf.extend(&f[3..]);
        buf.extend(&f);
        assert_eq!(take_frame(&mut buf).unwrap(), Some(body.clone()));
        assert_eq!(take_frame(&mut buf).unwrap(), Some(body));
        assert!(buf.is_empty());
    }

    /// The provisioner's end in tests: read the next RPC message of any kind.
    async fn next_msg(c: &mut Conn) -> Value {
        let dl = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(v) = take_frame(&mut c.buf).unwrap() {
                return v;
            }
            assert!(c.fill(dl).await.unwrap(), "timed out");
        }
    }

    fn call(seqid: u64, method: &str) -> Vec<u8> {
        frame(&Value::Array(vec![
            Value::from(0),
            Value::from(seqid),
            Value::from(method),
            Value::Array(vec![Value::Map(vec![])]),
        ]))
    }

    /// Both ways of meeting: the provisioner typed our phrase, or we typed its phrase.
    #[tokio::test]
    async fn accept_either_secret() {
        let r: Arc<dyn Router> = Arc::new(MemRouter::default());
        let (ours, theirs) = (Zeroizing::new([1u8; 32]), Zeroizing::new([2u8; 32]));
        let dl = Instant::now() + Duration::from_secs(5);
        // 1. The provisioner calls hello2 on our secret.
        let (_tx, mut rx) = mpsc::channel(1);
        let mut x = Conn::new(r.clone(), ours.clone(), [9; 16]);
        x.write(&call(1, HELLO2)).await.unwrap();
        let (mut ch, c) = Channel::accept(r.clone(), [7; 16], ours.clone(), &mut rx, dl).await.unwrap();
        assert_eq!((c.seqid, c.method.as_str()), (1, HELLO2));
        ch.reply(1, Ok(Value::from("res"))).await.unwrap();
        let v = next_msg(&mut x).await;
        assert_eq!(v, Value::Array(vec![Value::from(1), Value::from(1), Value::Nil, Value::from("res")]));
        // 2. We type the provisioner's phrase: kexStart on its secret, then its hello2 there.
        let (tx, mut rx) = mpsc::channel(1);
        let r2 = r.clone();
        let y = tokio::spawn(async move {
            let (_, c) = Channel::accept(r2, [8; 16], Zeroizing::new([3u8; 32]), &mut rx, dl).await.unwrap();
            c.method
        });
        tx.send(theirs.clone()).await.unwrap();
        let mut x = Conn::new(r, theirs, [9; 16]);
        let v = next_msg(&mut x).await;
        assert_eq!(v.as_array().unwrap()[1].as_str(), Some(KEX_START));
        x.write(&call(1, HELLO2)).await.unwrap();
        assert_eq!(y.await.unwrap(), HELLO2);
    }

    #[tokio::test]
    async fn channel_rejects_tampering_and_reordering() {
        let r = Arc::new(MemRouter::default());
        let secret = Zeroizing::new([5u8; 32]);
        let mut a = Conn::new(r.clone(), secret.clone(), [1; 16]);
        let mut b = Conn::new(r.clone(), secret.clone(), [2; 16]);
        a.write(b"hello").await.unwrap();
        a.write(b" world").await.unwrap();
        let dl = Instant::now() + Duration::from_secs(1);
        b.fill(dl).await.unwrap();
        assert_eq!(b.buf.iter().copied().collect::<Vec<u8>>(), b"hello world");
        // The same message again is out of sequence.
        let m = a.seal(2, b"x");
        assert!(b.open(&m).is_err());
        // Another secret does not open.
        let mut c = Conn::new(r.clone(), Zeroizing::new([6u8; 32]), [2; 16]);
        assert!(c.open(&a.seal(1, b"x")).is_err());
        // Our own messages are refused.
        let mut a2 = Conn::new(r, secret, [1; 16]);
        assert!(a2.open(&a.seal(1, b"x")).is_err());
    }
}
