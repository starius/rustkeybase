//! The encrypted local message cache (`docs/protocol/cache.md`).
//!
//! Verified, non-exploding messages of each conversation are kept in chunks of [`BLOCK`] message
//! ids, compressed (deflate) and then sealed with XChaCha20-Poly1305 under a random cache key held
//! in the vault. The [`Manifest`] (sealed the same way) is the source of truth: it names every
//! chunk file with its hash and version, and carries a generation that the vault also stores, so
//! restoring older cache files never brings back what was deleted. Each conversation's cache is
//! one contiguous id range ending at the newest message synced; changes (edits, deletes,
//! reactions, history deletes, retention) are applied by rewriting the chunks they touch.
//!
//! Everything here is synchronous file work: callers run it off the async threads. A commit is
//! [`Engine::prepare`] (writes the new chunk files), then the caller saves the new generation in
//! the vault, then [`Engine::finish`] (writes the manifest, deletes the replaced files).

use crate::chat::{self, Body, Item, Message};
use crate::crypto::{random_bytes, sha256};
use crate::error::{Error, Result};
use crate::msgpack::{self, Value};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

/// Message ids per chunk.
pub const BLOCK: u64 = 256;
/// The size cap: chunk and manifest bytes on disk (the user can set it, see [`valid_cap`]).
pub const DEFAULT_CAP: u64 = 1 << 30;
/// The smallest and largest caps the user can set.
pub const MIN_CAP: u64 = 128 << 20;
pub const MAX_CAP: u64 = 64 << 30;
/// A full cache stops being full once it holds less than this share of the cap.
const FULL_CLEAR_PERCENT: u64 = 75;

/// Whether `cap` is a size cap the user may set. For live tests only, the environment
/// variable `RUSTKEYBASE_TEST_CACHE_MIN_KIB` lowers the minimum (to fill a cache quickly).
pub fn valid_cap(cap: u64) -> bool {
    let min = std::env::var("RUSTKEYBASE_TEST_CACHE_MIN_KIB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(MIN_CAP, |k| k.saturating_mul(1024).min(MIN_CAP));
    (min..=MAX_CAP).contains(&cap)
}
/// The newest chunks of every conversation that history eviction never takes.
pub const PROTECTED_BLOCKS: u64 = 4;
/// Eviction stops once this share of the cap is left.
const LOW_WATER_PERCENT: u64 = 90;
/// Compressed payloads are padded to a multiple of this.
const PAD: usize = 4096;
/// 2: edits keep their text only while it is needed (`stripped`); a cache of format 1 is
/// refused and deleted when it is opened.
const FORMAT: u8 = 2;
const MAGIC: &[u8; 8] = b"RKBCACHE";
const KIND_MANIFEST: u8 = 1;
const KIND_CHUNK: u8 = 2;
const HEADER_LEN: usize = 8 + 1 + 1 + 8;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MANIFEST: &str = "manifest";
/// Refuse to inflate more than this (a damaged chunk).
const MAX_PLAIN: u64 = 64 << 20;
/// Superseder links kept for messages below a conversation's range.
/// At most this many delete tombstones per conversation: past it the oldest go, and nothing
/// below them is stored again (see [`Kept::floor`]).
const MAX_TOMBSTONES: usize = 100_000;
/// At most this many deleters per tombstone (claims by others than the author or an admin
/// count until the target is known); past it the conversation's floor rises above the target.
const MAX_CLAIMS: usize = 16;
const MAX_PENDING: usize = 20_000;
const MAX_FREQ: u32 = 1_000;

fn cache_err(m: impl std::fmt::Display) -> Error {
    Error::Cache(m.to_string())
}

/// The cache directory of the vault at `vault`: `<vault>.cache` next to it.
pub fn dir_for(vault: &Path) -> PathBuf {
    let mut name = vault.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".cache");
    vault.with_file_name(name)
}

/// Delete a cache directory and everything in it (missing is fine).
pub fn remove_dir(dir: &Path) -> Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------
// Sealing

fn header(kind: u8, generation: u64) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..8].copy_from_slice(MAGIC);
    h[8] = FORMAT;
    h[9] = kind;
    h[10..].copy_from_slice(&generation.to_be_bytes());
    h
}

/// `header || nonce || XChaCha20-Poly1305(len || deflate(payload) || padding)` with
/// `header || nonce || context` as associated data.
fn seal(key: &[u8; 32], kind: u8, generation: u64, context: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let cap = (4 + payload.len() + payload.len() / 16 + 1024).next_multiple_of(PAD);
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(&[0; 4]);
    let mut enc = flate2::write::DeflateEncoder::new(buf, flate2::Compression::default());
    let written = enc.write_all(payload);
    let mut plain = Zeroizing::new(enc.finish()?);
    written?;
    let n = u32::try_from(plain.len() - 4).map_err(|_| cache_err("chunk too large"))?;
    plain[..4].copy_from_slice(&n.to_be_bytes());
    let padded = plain.len().next_multiple_of(PAD);
    plain.resize(padded, 0);
    let nonce = random_bytes::<NONCE_LEN>();
    let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plain.len() + TAG_LEN);
    out.extend_from_slice(&header(kind, generation));
    out.extend_from_slice(&nonce);
    let aad = [&out[..], context].concat();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt((&nonce).into(), Payload { msg: &plain, aad: &aad })
        .map_err(|_| cache_err("encryption failed"))?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a sealed file of `kind`: its generation and payload.
fn open_sealed(key: &[u8; 32], data: &[u8], kind: u8, context: &[u8]) -> Result<(u64, Zeroizing<Vec<u8>>)> {
    if data.len() < HEADER_LEN + NONCE_LEN + TAG_LEN
        || &data[..8] != MAGIC
        || data[8] != FORMAT
        || data[9] != kind
    {
        return Err(cache_err("not a cache file of this kind or version"));
    }
    let generation = u64::from_be_bytes(data[10..HEADER_LEN].try_into().expect("8 bytes"));
    let (head, ct) = data.split_at(HEADER_LEN + NONCE_LEN);
    let aad = [head, context].concat();
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(key.into())
            .decrypt(head[HEADER_LEN..].into(), Payload { msg: ct, aad: &aad })
            .map_err(|_| cache_err("authentication failed"))?,
    );
    let n = u32::from_be_bytes(plain[..4].try_into().expect("4 bytes")) as usize;
    let deflated = plain
        .get(4..4 + n)
        .ok_or_else(|| cache_err("bad length"))?;
    let mut out = Zeroizing::new(Vec::with_capacity(n * 6 + 1024));
    flate2::read::DeflateDecoder::new(deflated)
        .take(MAX_PLAIN)
        .read_to_end(&mut out)
        .map_err(|_| cache_err("bad compressed data"))?;
    Ok((generation, out))
}

fn manifest_context(uid: &str) -> Vec<u8> {
    [b"manifest".as_slice(), uid.as_bytes()].concat()
}

fn chunk_context(uid: &str, conv: &str, block: u64, version: u64, file: &str) -> Vec<u8> {
    let mut c = b"chunk".to_vec();
    for part in [uid.as_bytes(), conv.as_bytes(), file.as_bytes()] {
        c.extend_from_slice(&(part.len() as u32).to_be_bytes());
        c.extend_from_slice(part);
    }
    c.extend_from_slice(&block.to_be_bytes());
    c.extend_from_slice(&version.to_be_bytes());
    c
}

// ---------------------------------------------------------------------------------------------
// Records

/// A cached message: a verified message, or a stub without content for one that is not kept.
#[derive(Debug)]
pub struct Record {
    pub id: u64,
    pub ctime: i64,
    pub kind: Kind,
    /// Ids of the messages that change this one (edits, reactions, uploads, deletes).
    pub supers: Vec<u64>,
    /// The edit whose text the body holds, or whose identity a failure stub must still
    /// recover before showing a fetched original (0: no applied edit).
    pub edited_by: u64,
    /// A delete or history delete whose sender had the admin rights to remove others'
    /// messages when it was received.
    pub admin: bool,
    /// An edit whose text was removed: its target holds it, a newer edit replaced it, its
    /// target was deleted, or it never applies (see [`Work::settle`]).
    pub stripped: bool,
}

#[derive(Debug)]
pub enum Kind {
    /// Verified when it was received (see the module docs).
    Msg(Box<Message>),
    /// An exploding message: never stored, fetched again when shown.
    Exploding { etime: i64 },
    /// It failed to unbox or verify: fetched (and tried) again when shown.
    Failed,
}

impl Drop for Record {
    fn drop(&mut self) {
        if let Kind::Msg(m) = &mut self.kind {
            m.wipe_body(Body::Empty);
        }
    }
}

impl Record {
    /// What is kept of a fetched item: exploding and failed ones become stubs.
    pub fn from_item(it: &Item) -> Record {
        let kind = match (&it.msg, it.explode) {
            (_, Some(x)) => Kind::Exploding { etime: x.etime },
            (Err(_), None) => Kind::Failed,
            (Ok(m), None) => Kind::Msg(Box::new(m.clone())),
        };
        Record {
            id: it.id,
            ctime: it.ctime,
            kind,
            supers: Vec::new(),
            edited_by: it.cached_edit.unwrap_or(0),
            admin: false,
            stripped: false,
        }
    }

    fn is_deleted(&self) -> bool {
        self.message().is_some_and(|m| matches!(m.body, Body::Deleted))
    }

    /// The item of a stored message (`None` for a stub).
    pub fn into_item(mut self) -> Option<Item> {
        let Kind::Msg(m) = std::mem::replace(&mut self.kind, Kind::Failed) else {
            return None;
        };
        let cached_edit = (self.edited_by > 0 && matches!(m.body, Body::Text { .. } | Body::Attachment(_)))
            .then_some(self.edited_by);
        Some(Item {
            id: self.id,
            ctime: self.ctime,
            msg: Ok(*m),
            explode: None,
            sender: None,
            cached_edit,
        })
    }

    /// A stub whose message must be fetched again to be shown (an exploded message's ash line
    /// is shown for a week; after that nothing is).
    pub fn needs_fetch(&self, now: i64) -> bool {
        match self.kind {
            Kind::Msg(_) => false,
            Kind::Failed => true,
            Kind::Exploding { etime } => etime.saturating_add(chat::SHOW_EXPLOSION_MS) >= now,
        }
    }

    fn message(&self) -> Option<&Message> {
        match &self.kind {
            Kind::Msg(m) => Some(m),
            _ => None,
        }
    }

    /// Purge the content (a delete, history delete or retention): the body becomes "deleted".
    /// Returns whether anything changed.
    fn purge(&mut self) -> bool {
        match &mut self.kind {
            Kind::Msg(m)
                if !matches!(m.typ, chat::MT_DELETE | chat::MT_TLFNAME | chat::MT_DELETEHISTORY)
                    && !matches!(m.body, Body::Deleted) =>
            {
                m.wipe_body(Body::Deleted);
                self.stripped = false;
                true
            }
            _ => false,
        }
    }

    /// Apply edit `by` (from `sender`, with `text`) if it is its author's and newer than the
    /// edit applied: the text of a text message, the caption of an attachment (as `render`
    /// applies edits). Returns whether the record changed.
    fn set_edit(&mut self, by: u64, sender: &str, text: &str) -> bool {
        if by <= self.edited_by {
            return false;
        }
        let Kind::Msg(m) = &mut self.kind else { return false };
        if m.sender_uid != sender {
            return false;
        }
        let body = match &mut m.body {
            Body::Text { body, .. } => body,
            Body::Attachment(a) => &mut a.object.title,
            _ => return false,
        };
        body.zeroize();
        *body = text.to_string();
        self.edited_by = by;
        true
    }

    /// The text an edit of this message replaces: a text's body, an attachment's caption.
    fn editable_text(&self) -> Option<&str> {
        match &self.message()?.body {
            Body::Text { body, .. } => Some(body),
            Body::Attachment(a) => Some(&a.object.title),
            _ => None,
        }
    }

    /// Its encoding (as stored in a chunk, before compression and padding).
    fn encoded(&self) -> Zeroizing<Vec<u8>> {
        encode_records(std::iter::once(self))
    }

    /// In a store that may not grow the cache (`Ingest::sanitize_only`): a stored message that
    /// became larger than `before` (its earlier encoding; empty: none) is kept as a stub,
    /// fetched again when shown (its links and marks stay). `strict`: any change does (sizes
    /// on disk are compressed: what is shorter may still take more room).
    fn fit(&mut self, before: &[u8], strict: bool) {
        let now = self.encoded();
        if if strict { *now != *before } else { now.len() > before.len() } {
            self.unstore();
        }
    }

    /// Make a stored message a stub fetched again when shown (its content goes). An edit is
    /// stripped instead: its target, sender and header hash stay, so its target is not taken
    /// for unedited when fetched again.
    fn unstore(&mut self) -> bool {
        let Kind::Msg(m) = &mut self.kind else { return false };
        if matches!(m.body, Body::Edit { .. }) {
            return self.strip();
        }
        m.wipe_body(Body::Empty);
        // Keep the applied-edit dependency even after its derived plaintext is gone.
        // Otherwise a subsequent fetch could present the original without its known edit.
        (self.kind, self.stripped) = (Kind::Failed, false);
        true
    }

    /// Remove the text of an edit. Returns whether the record changed.
    fn strip(&mut self) -> bool {
        let Kind::Msg(m) = &mut self.kind else { return false };
        let Body::Edit { body, .. } = &mut m.body else { return false };
        if self.stripped {
            return false;
        }
        body.zeroize();
        self.stripped = true;
        true
    }

    /// The target of an edit whose text was stripped.
    pub fn stripped_edit_of(&self) -> Option<u64> {
        self.edit_of().filter(|_| self.stripped).map(|(t, _)| t)
    }

    /// What a copy of this stripped edit fetched again must be: an edit of the same target by
    /// the same sender, with the same (signed) header hash. (target, sender, header hash.)
    pub fn stripped_edit(&self) -> Option<(u64, String, [u8; 32])> {
        let (t, sender) = self.edit_of().filter(|_| self.stripped)?;
        Some((t, sender.to_string(), self.message()?.header_hash))
    }

    /// The target and sender of an edit (`None`: not an edit).
    fn edit_of(&self) -> Option<(u64, &str)> {
        match &self.message()?.body {
            Body::Edit { target, .. } => Some((*target, &self.message()?.sender_uid)),
            _ => None,
        }
    }

    fn add_super(&mut self, id: u64) -> bool {
        if id == self.id || self.supers.contains(&id) {
            return false;
        }
        self.supers.push(id);
        self.supers.sort_unstable();
        true
    }
}

/// The items to render cached records with. An edit whose text was stripped shows its target's
/// current text if the target is among `recs` (its text is this edit's, or a newer edit's that
/// `render` applies after it); without its target it is left out (rendered with a copy of the
/// target from the server, it would undo the edit).
pub fn into_items(recs: impl IntoIterator<Item = Record>) -> Vec<Item> {
    let recs: Vec<Record> = recs.into_iter().collect();
    let wanted: BTreeSet<u64> = recs
        .iter()
        .filter(|r| r.stripped)
        .filter_map(|r| r.edit_of().map(|(t, _)| t))
        .collect();
    // Target -> its author and current text.
    let mut current: BTreeMap<u64, (String, Option<Zeroizing<String>>)> = BTreeMap::new();
    for r in recs.iter().filter(|r| wanted.contains(&r.id)) {
        if let Some(m) = r.message() {
            current.insert(r.id, (m.sender_uid.clone(), r.editable_text().map(|t| Zeroizing::new(t.to_string()))));
        }
    }
    recs.into_iter()
        .filter_map(|mut r| {
            if r.stripped
                && let Some((target, sender)) = r.edit_of()
            {
                let (author, text) = current.get(&target)?;
                if author == sender
                    && let Some(text) = text
                    && let Kind::Msg(m) = &mut r.kind
                    && let Body::Edit { body, .. } = &mut m.body
                {
                    body.push_str(text);
                }
            }
            r.into_item()
        })
        .collect()
}

/// Purge a message fetched from the server as a cached one would be (history deletes and
/// retention below the cache's mark): its body becomes "deleted".
pub fn purge_item(it: &mut Item) {
    if let Ok(m) = &mut it.msg
        && !matches!(m.typ, chat::MT_DELETE | chat::MT_TLFNAME | chat::MT_DELETEHISTORY)
        && !matches!(m.body, Body::Deleted)
    {
        m.wipe_body(Body::Deleted);
    }
}

/// Zeroize every string and byte string of a value tree.
/// Wipe the texts of changes not applied.
fn wipe_changes(changes: &mut [Change]) {
    for c in changes {
        if let Change::Ingest(i) = c {
            i.items.iter_mut().for_each(Item::wipe);
        }
    }
}

fn wipe_value(v: &mut Value) {
    match std::mem::replace(v, Value::Nil) {
        Value::String(s) => s.into_bytes().zeroize(),
        Value::Binary(mut b) => b.zeroize(),
        Value::Array(mut a) => a.iter_mut().for_each(wipe_value),
        Value::Map(mut m) => m.iter_mut().for_each(|(k, v)| {
            wipe_value(k);
            wipe_value(v)
        }),
        _ => {}
    }
}

/// A decoded map whose fields are taken out (moved, not copied); what is left is wiped.
struct Fields(Vec<(Value, Value)>);

impl Drop for Fields {
    fn drop(&mut self) {
        for (k, v) in &mut self.0 {
            wipe_value(k);
            wipe_value(v);
        }
    }
}

impl Fields {
    fn of(v: Value) -> Result<Fields> {
        match v {
            Value::Map(m) => Ok(Fields(m)),
            mut other => {
                wipe_value(&mut other);
                Err(cache_err("record is not a map"))
            }
        }
    }
    fn take(&mut self, k: &str) -> Value {
        self.0
            .iter_mut()
            .find(|(key, _)| key.as_str() == Some(k))
            .map_or(Value::Nil, |(_, v)| std::mem::replace(v, Value::Nil))
    }
    fn u64(&mut self, k: &str) -> u64 {
        self.take(k).as_u64().unwrap_or(0)
    }
    fn i64(&mut self, k: &str) -> i64 {
        self.take(k).as_i64().unwrap_or(0)
    }
    fn bool(&mut self, k: &str) -> bool {
        self.take(k).as_bool().unwrap_or(false)
    }
    fn string(&mut self, k: &str) -> Result<String> {
        match self.take(k) {
            Value::String(s) => match s.into_str() {
                Some(s) => Ok(s),
                None => Err(cache_err("bad string")),
            },
            Value::Nil => Ok(String::new()),
            mut other => {
                wipe_value(&mut other);
                Err(cache_err("expected a string"))
            }
        }
    }
    fn opt_string(&mut self, k: &str) -> Result<Option<String>> {
        if matches!(self.0.iter().find(|(key, _)| key.as_str() == Some(k)), None | Some((_, Value::Nil))) {
            return Ok(None);
        }
        self.string(k).map(Some)
    }
    fn bytes(&mut self, k: &str) -> Vec<u8> {
        match self.take(k) {
            Value::Binary(b) => b,
            mut other => {
                wipe_value(&mut other);
                Vec::new()
            }
        }
    }
    fn hash(&mut self, k: &str) -> Result<[u8; 32]> {
        self.bytes(k).try_into().map_err(|_| cache_err("bad hash"))
    }
    fn ids(&mut self, k: &str) -> Vec<u64> {
        match self.take(k) {
            Value::Array(a) => a.iter().filter_map(Value::as_u64).collect(),
            _ => Vec::new(),
        }
    }
}

fn ids_value(ids: &[u64]) -> Value {
    Value::Array(ids.iter().map(|&i| Value::from(i)).collect())
}

fn attachment_value(a: &crate::attachments::Attachment) -> Value {
    msgpack::map([
        ("object", a.object.to_value()),
        ("previews", Value::Array(a.previews.iter().map(|p| p.to_value()).collect())),
        ("preview", a.preview.as_ref().map_or(Value::Nil, |p| p.to_value())),
        ("uploaded", Value::from(a.uploaded)),
    ])
}

fn take_attachment(f: &mut Fields) -> Box<crate::attachments::Attachment> {
    let mut v = f.take("a");
    let a = crate::attachments::Attachment::from_value(&v);
    wipe_value(&mut v);
    Box::new(a)
}

fn body_value(b: &Body) -> Value {
    let k = |n: i64| ("k", Value::from(n));
    match b {
        Body::Text { body, reply_to } => msgpack::map([
            k(1),
            ("x", Value::from(body.as_str())),
            ("r", reply_to.map_or(Value::Nil, Value::from)),
        ]),
        Body::Attachment(a) => msgpack::map([k(2), ("a", attachment_value(a))]),
        Body::AttachmentUploaded { target, attachment } => {
            msgpack::map([k(3), ("g", Value::from(*target)), ("a", attachment_value(attachment))])
        }
        Body::Edit { target, body } => {
            msgpack::map([k(4), ("g", Value::from(*target)), ("x", Value::from(body.as_str()))])
        }
        Body::Delete { targets } => msgpack::map([k(5), ("gs", ids_value(targets))]),
        Body::Reaction { target, emoji } => {
            msgpack::map([k(6), ("g", Value::from(*target)), ("x", Value::from(emoji.as_str()))])
        }
        Body::Metadata { title } => msgpack::map([k(7), ("x", Value::from(title.as_str()))]),
        Body::Headline { headline } => msgpack::map([k(8), ("x", Value::from(headline.as_str()))]),
        Body::Join => msgpack::map([k(9)]),
        Body::Leave => msgpack::map([k(10)]),
        Body::DeleteHistory { upto } => msgpack::map([k(11), ("u", Value::from(*upto))]),
        Body::Deleted => msgpack::map([k(12)]),
        Body::Exploded => msgpack::map([k(13)]),
        Body::Empty => msgpack::map([k(14)]),
        Body::System { text } => msgpack::map([k(15), ("x", Value::from(text.as_str()))]),
        Body::Unsupported { typ } => msgpack::map([k(16), ("y", Value::from(*typ))]),
    }
}

fn take_body(v: Value) -> Result<Body> {
    let mut f = Fields::of(v)?;
    Ok(match f.u64("k") {
        1 => Body::Text {
            body: f.string("x")?,
            reply_to: f.take("r").as_u64(),
        },
        2 => Body::Attachment(take_attachment(&mut f)),
        3 => Body::AttachmentUploaded {
            target: f.u64("g"),
            attachment: take_attachment(&mut f),
        },
        4 => Body::Edit {
            target: f.u64("g"),
            body: f.string("x")?,
        },
        5 => Body::Delete { targets: f.ids("gs") },
        6 => Body::Reaction {
            target: f.u64("g"),
            emoji: f.string("x")?,
        },
        7 => Body::Metadata { title: f.string("x")? },
        8 => Body::Headline { headline: f.string("x")? },
        9 => Body::Join,
        10 => Body::Leave,
        11 => Body::DeleteHistory { upto: f.u64("u") },
        12 => Body::Deleted,
        13 => Body::Exploded,
        14 => Body::Empty,
        15 => Body::System { text: f.string("x")? },
        16 => Body::Unsupported { typ: f.i64("y") },
        _ => return Err(cache_err("unknown body kind")),
    })
}

fn record_value(r: &Record) -> Value {
    let mut fields = vec![
        ("i", Value::from(r.id)),
        ("c", Value::from(r.ctime)),
        ("s", ids_value(&r.supers)),
    ];
    if r.edited_by > 0 {
        fields.push(("ed", Value::from(r.edited_by)));
    }
    if r.admin {
        fields.push(("ad", Value::from(true)));
    }
    if r.stripped {
        fields.push(("st", Value::from(true)));
    }
    match &r.kind {
        Kind::Exploding { etime } => {
            fields.push(("k", Value::from(1)));
            fields.push(("e", Value::from(*etime)));
        }
        Kind::Failed => fields.push(("k", Value::from(2))),
        Kind::Msg(m) => {
            fields.extend([
                ("k", Value::from(0)),
                ("t", Value::from(m.typ)),
                ("su", Value::from(m.sender_uid.as_str())),
                ("sd", Value::from(m.sender_device.as_str())),
                ("sn", Value::from(m.sender_name.as_str())),
                ("dn", Value::from(m.device_name.as_str())),
                ("rl", Value::from(m.revoked_later)),
                ("pi", Value::from(m.past_incarnation)),
                ("es", Value::from(m.sender_eldest_seqno)),
                ("hh", msgpack::bin(m.header_hash.to_vec())),
                ("bh", m.body_hash.map_or(Value::Nil, |h| msgpack::bin(h.to_vec()))),
                (
                    "p",
                    Value::Array(
                        m.prev
                            .iter()
                            .map(|(id, h)| Value::Array(vec![Value::from(*id), msgpack::bin(h.to_vec())]))
                            .collect(),
                    ),
                ),
                ("o", msgpack::bin(m.outbox_id.clone())),
                ("bu", m.bot_uid.as_deref().map_or(Value::Nil, Value::from)),
                ("b", body_value(&m.body)),
            ]);
        }
    }
    msgpack::map(fields)
}

fn take_record(v: Value) -> Result<Record> {
    let mut f = Fields::of(v)?;
    let (id, ctime, supers) = (f.u64("i"), f.i64("c"), f.ids("s"));
    let (edited_by, admin, stripped) = (f.u64("ed"), f.bool("ad"), f.bool("st"));
    let kind = match f.u64("k") {
        1 => Kind::Exploding { etime: f.i64("e") },
        2 => Kind::Failed,
        0 => {
            let prev = match f.take("p") {
                Value::Array(a) => a
                    .into_iter()
                    .map(|p| match p {
                        Value::Array(mut x) if x.len() == 2 => {
                            let h = std::mem::replace(&mut x[1], Value::Nil);
                            let h: [u8; 32] = msgpack::as_array(&h)?;
                            Ok((x[0].as_u64().unwrap_or(0), h))
                        }
                        _ => Err(cache_err("bad prev")),
                    })
                    .collect::<Result<Vec<_>>>()?,
                _ => Vec::new(),
            };
            let bh = f.bytes("bh");
            Kind::Msg(Box::new(Message {
                id,
                ctime,
                typ: f.i64("t"),
                sender_uid: f.string("su")?,
                sender_device: f.string("sd")?,
                sender_name: f.string("sn")?,
                device_name: f.string("dn")?,
                revoked_later: f.bool("rl"),
                past_incarnation: f.bool("pi"),
                sender_eldest_seqno: f.u64("es"),
                header_hash: f.hash("hh")?,
                body_hash: if bh.is_empty() {
                    None
                } else {
                    Some(bh.try_into().map_err(|_| cache_err("bad hash"))?)
                },
                prev,
                outbox_id: f.bytes("o"),
                bot_uid: f.opt_string("bu")?,
                body: take_body(f.take("b"))?,
            }))
        }
        _ => return Err(cache_err("unknown record kind")),
    };
    Ok(Record {
        id,
        ctime,
        kind,
        supers,
        edited_by,
        admin,
        stripped,
    })
}

fn encode_records<'a>(recs: impl Iterator<Item = &'a Record>) -> Zeroizing<Vec<u8>> {
    let mut v = Value::Array(recs.map(record_value).collect());
    let mut out = Zeroizing::new(Vec::with_capacity(64 * 1024));
    rmpv::encode::write_value(&mut *out, &v).expect("writing to a Vec cannot fail");
    wipe_value(&mut v);
    out
}

fn decode_records(data: &[u8]) -> Result<Vec<Record>> {
    match msgpack::decode(data)? {
        Value::Array(a) => a.into_iter().map(take_record).collect(),
        mut other => {
            wipe_value(&mut other);
            Err(cache_err("chunk is not a list"))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Manifest

/// The cache's index (sealed in the file `manifest`). Holds no message content.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Manifest {
    pub generation: u64,
    /// GreedyDual inflation value (the priority of the last evicted chunk).
    pub l: f64,
    /// Every chunk write gets the next version (bound into its associated data).
    pub next_version: u64,
    /// The cache is full since this time (ms; 0: it is not): it had to evict history it would
    /// otherwise keep to stay under the cap, and still holds at least
    /// [`FULL_CLEAR_PERCENT`] of it (`docs/protocol/cache.md` §5).
    pub full_since: i64,
    /// Hex conversation id -> its cached range. Ignore the old `convs` field:
    /// overlapping tail sync could claim history it never stored. Opening
    /// collects the unreferenced chunks while preserving `kept` below.
    #[serde(rename = "ranges_v2")]
    pub convs: BTreeMap<String, ConvEntry>,
    /// Hex conversation id -> what is known of its deletions, kept whatever happens to its
    /// cached range (eviction of chunks or of the whole conversation, damage, a range started
    /// over). Forgotten with the conversation (left, cleared, logout).
    pub kept: BTreeMap<String, Kept>,
}

/// The deletions known in one conversation (ids and deleters only, no content).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    /// Everything below this id is purged (history deletes, retention expunges).
    pub purge_below: u64,
    /// Nothing below this id is stored (tombstones dropped at the cap: what they deleted might
    /// come back); such messages are only shown, as fetched.
    pub floor: u64,
    /// Target -> every verified delete of it seen: a copy of the target stored or shown later
    /// is purged if one of them is its author's or an admin's.
    pub tombstones: BTreeMap<u64, Tombstone>,
}

/// One conversation's cached range `[lo, hi]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConvEntry {
    pub lo: u64,
    pub hi: u64,
    /// `lo` is the beginning of the conversation.
    pub start: bool,
    /// Block number -> chunk.
    pub chunks: BTreeMap<u64, ChunkRef>,
    /// Superseder links for messages below `lo` (target -> superseders).
    pub pending: BTreeMap<u64, Vec<u64>>,
    /// Everything below this id is purged (history deletes, retention expunges)...
    pub purge_below: u64,
    /// ... and was purged up to here.
    pub purged: u64,
    /// GDSF: uses (opens, searches) and the inflation value at the last use.
    pub freq: u32,
    pub base: f64,
    /// Last use (ms).
    pub last_access: i64,
}

/// What the cache knows about messages it may not hold (see [`Engine::known_below`]).
#[derive(Debug, Default)]
pub struct Known {
    /// Everything below is purged (history deletes, retention).
    pub purge_below: u64,
    /// Cached superseders of the messages (deletes, edits, reactions).
    pub supers: Vec<Record>,
    /// Deletes of the messages.
    pub deleted: BTreeMap<u64, Tombstone>,
}

/// The deletes of one message (see [`Kept::tombstones`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Tombstone {
    /// A delete came from a sender with the admin rights to remove others' messages.
    pub admin: bool,
    /// The senders of the other deletes (one of them may be the author).
    pub senders: BTreeSet<String>,
}

impl Tombstone {
    /// Whether it removes a message sent by `author`.
    pub fn removes(&self, author: &str) -> bool {
        self.admin || self.senders.contains(author)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ChunkRef {
    /// File name (32 hex digits).
    pub file: String,
    pub version: u64,
    /// Bytes on disk.
    pub size: u64,
    /// SHA-256 of the file (hex).
    pub hash: String,
    /// Records.
    pub count: u32,
    /// Oldest time of a message with content in it (ms; `i64::MAX` if none): retention scans.
    pub live_min_ctime: i64,
}

/// What the cache holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub bytes: u64,
    pub conversations: usize,
    pub chunks: usize,
    pub messages: u64,
    /// The size cap in force.
    pub cap: u64,
    /// Full since this time (ms), if it is full.
    pub full_since: Option<i64>,
}

// ---------------------------------------------------------------------------------------------
// Changes

/// Messages fetched or pushed for one conversation, to store.
#[derive(Default, Clone)]
pub struct Ingest {
    pub conv: Vec<u8>,
    /// Unboxed items (verified or not; exploding ones and failures become stubs).
    pub items: Vec<Item>,
    /// The items are every message the server has with an id in `[lo, hi]`; `true`: there is
    /// nothing older. `None` (pushes): only items that follow the cached range join it.
    pub covered: Option<(u64, u64, bool)>,
    /// Superseders the server names per message (`supersededBy`, reactions).
    pub server_supers: BTreeMap<u64, Vec<u64>>,
    /// Deletes and history deletes among `items` whose sender has the admin rights `render`
    /// requires to remove others' messages.
    pub admin: BTreeSet<u64>,
    /// Only what changes the cache's existing contents: edits, deletes, tombstones and history
    /// deletes apply, and records inside the cached range are refreshed, but the range does
    /// not grow and no conversation is added (a store without eviction that did not fit).
    pub sanitize_only: bool,
}

#[derive(Clone)]
pub enum Change {
    Ingest(Ingest),
    /// Retention: purge below `upto` (the conversation's expunge) and, with `before_ms`,
    /// messages sent before that time (an expire-after policy).
    Purge {
        conv: Vec<u8>,
        upto: u64,
        before_ms: Option<i64>,
    },
    /// Make these stored messages stubs fetched again when shown (their content goes): ones
    /// that no longer verify with what is known of their senders now, and what they changed.
    Unstore { conv: Vec<u8>, ids: BTreeSet<u64> },
    /// Forget a conversation.
    Drop(Vec<u8>),
    /// Forget every conversation not in the set.
    Retain(BTreeSet<Vec<u8>>),
    /// Forget everything.
    Clear,
}

/// New chunk files written by [`Engine::prepare`] and the manifest to commit.
pub struct Prepared {
    m: Manifest,
    written: Vec<String>,
    obsolete: Vec<String>,
}

impl Prepared {
    pub fn generation(&self) -> u64 {
        self.m.generation
    }
}

/// A chunk to read and open (runs without the engine; see [`Engine::jobs`]).
pub struct BlockJob {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    context: Vec<u8>,
    hash: String,
    pub block: u64,
    /// The exact chunk this job reads. A later write can replace it at the same block.
    pub version: u64,
}

impl BlockJob {
    pub fn run(&self) -> Result<Vec<Record>> {
        let data = std::fs::read(&self.path)?;
        if hex::encode(sha256(&data)) != self.hash {
            return Err(cache_err("chunk does not match the manifest"));
        }
        let (_, plain) = open_sealed(&self.key, &data, KIND_CHUNK, &self.context)?;
        decode_records(&plain)
    }

    /// The chunk's decrypted, decompressed bytes (tests that look for plaintext).
    #[cfg(test)]
    pub(crate) fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>> {
        let data = std::fs::read(&self.path)?;
        Ok(open_sealed(&self.key, &data, KIND_CHUNK, &self.context)?.1)
    }
}

// ---------------------------------------------------------------------------------------------
// Engine

/// An open cache directory: the key, the manifest and the size cap.
pub struct Engine {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
    uid: String,
    m: Manifest,
    cap: u64,
    /// At most this many pending links per conversation ([`MAX_PENDING`]).
    max_pending: usize,
    manifest_size: u64,
    /// Files dropped outside a commit (damaged chunks), deleted after the next one.
    garbage: Vec<String>,
}

/// Create the directory (0700) if needed; refuse anything but a directory.
fn ensure_dir(dir: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(cache_err("the cache path is not a directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

impl Engine {
    /// Open (or start) the cache in `dir` for account `uid`. The manifest must carry the
    /// vault's `generation`; otherwise (an older manifest restored, a damaged one, or a crash
    /// between the vault and manifest writes) everything is deleted. Files the manifest does not
    /// name are deleted.
    pub fn open(dir: &Path, key: &[u8; 32], uid: &str, generation: u64) -> Result<Engine> {
        Self::open_with_cap(dir, key, uid, generation, DEFAULT_CAP)
    }

    pub fn open_with_cap(dir: &Path, key: &[u8; 32], uid: &str, generation: u64, cap: u64) -> Result<Engine> {
        ensure_dir(dir)?;
        let fresh = || Manifest {
            generation,
            ..Default::default()
        };
        let (m, size) = match std::fs::read(dir.join(MANIFEST)) {
            Ok(data) => {
                let opened = open_sealed(key, &data, KIND_MANIFEST, &manifest_context(uid)).and_then(|(g, plain)| {
                    let m: Manifest = rmp_serde::from_slice(&plain).map_err(|_| cache_err("bad manifest"))?;
                    if g != generation || m.generation != generation {
                        return Err(cache_err("manifest generation is not the vault's"));
                    }
                    Ok(m)
                });
                match opened {
                    Ok(m) => (m, data.len() as u64),
                    Err(e) => {
                        crate::log::failed(module_path!(), "opening the message cache (it is cleared)", &e);
                        (fresh(), 0)
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (fresh(), 0),
            Err(e) => return Err(e.into()),
        };
        let mut eng = Engine {
            dir: dir.to_owned(),
            key: Zeroizing::new(*key),
            uid: uid.to_string(),
            m,
            cap,
            max_pending: MAX_PENDING,
            manifest_size: size,
            garbage: Vec::new(),
        };
        eng.collect_garbage()?;
        Ok(eng)
    }

    /// Delete every file the manifest does not name.
    fn collect_garbage(&mut self) -> Result<()> {
        let named: BTreeSet<&str> = self
            .m
            .convs
            .values()
            .flat_map(|e| e.chunks.values().map(|c| c.file.as_str()))
            .collect();
        let manifest_ok = self.manifest_size > 0;
        let mut removed = false;
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let keep = named.contains(name.as_ref()) || (name == MANIFEST && manifest_ok);
            if !keep {
                let p = entry.path();
                let r = if entry.file_type()?.is_dir() {
                    std::fs::remove_dir_all(&p)
                } else {
                    std::fs::remove_file(&p)
                };
                r?;
                removed = true;
            }
        }
        if removed {
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.m.generation
    }

    pub fn manifest(&self) -> &Manifest {
        &self.m
    }

    /// The cached range of a conversation: `(lo, hi, start)`.
    pub fn range(&self, conv: &[u8]) -> Option<(u64, u64, bool)> {
        self.m.convs.get(&hex::encode(conv)).map(|e| (e.lo, e.hi, e.start))
    }

    pub fn status(&self) -> Status {
        Status {
            bytes: self.total_bytes(&self.m),
            conversations: self.m.convs.len(),
            chunks: self.m.convs.values().map(|e| e.chunks.len()).sum(),
            messages: self
                .m
                .convs
                .values()
                .flat_map(|e| e.chunks.values())
                .map(|c| u64::from(c.count))
                .sum(),
            cap: self.cap,
            full_since: (self.m.full_since > 0).then_some(self.m.full_since),
        }
    }

    /// Set the size cap (in force from the next commit, which evicts down to it if needed;
    /// commit with no changes to apply it now). Callers validate a user's choice
    /// ([`valid_cap`]).
    pub fn set_cap(&mut self, cap: u64) {
        self.cap = cap;
    }

    fn total_bytes(&self, m: &Manifest) -> u64 {
        let chunks: u64 = m.convs.values().flat_map(|e| e.chunks.values()).map(|c| c.size).sum();
        chunks + self.manifest_size.max(if m.convs.is_empty() { 0 } else { PAD as u64 })
    }

    /// Record a use of a conversation (an open or a search), for eviction.
    pub fn touch(&mut self, conv: &[u8], now: i64) {
        let l = self.m.l;
        if let Some(e) = self.m.convs.get_mut(&hex::encode(conv)) {
            e.freq = (e.freq + 1).min(MAX_FREQ);
            e.base = l;
            e.last_access = now;
        }
    }

    /// Jobs reading the chunks of `conv` that hold ids in `[from, to]` (within the range).
    pub fn jobs(&self, conv: &[u8], from: u64, to: u64) -> Vec<BlockJob> {
        let key = hex::encode(conv);
        let Some(e) = self.m.convs.get(&key) else {
            return Vec::new();
        };
        let (from, to) = (from.max(e.lo), to.min(e.hi));
        if from > to {
            return Vec::new();
        }
        e.chunks
            .range(from / BLOCK..=to / BLOCK)
            .map(|(b, c)| self.job(&key, *b, c))
            .collect()
    }

    /// The numbers of the chunks of `conv` holding ids in `[from, to]`, in order.
    pub fn blocks(&self, conv: &[u8], from: u64, to: u64) -> Vec<u64> {
        match self.m.convs.get(&hex::encode(conv)) {
            Some(e) if from <= to => e.chunks.range(from / BLOCK..=to / BLOCK).map(|(b, _)| *b).collect(),
            _ => Vec::new(),
        }
    }

    /// What the cache knows about messages `ids` of `conv` that it does not hold (below its
    /// range): everything below the first id returned is purged (history deletes, retention),
    /// and the records are the cached superseders of `ids` (deletes, edits, reactions).
    /// [`Self::known_below`] without the superseders (reads no chunk).
    pub fn known_deletes(&self, conv: &[u8], ids: &BTreeSet<u64>) -> Known {
        let key = hex::encode(conv);
        let kept = self.m.kept.get(&key);
        Known {
            purge_below: kept.map_or(0, |k| k.purge_below),
            supers: Vec::new(),
            deleted: match kept {
                Some(k) => ids.iter().filter_map(|id| k.tombstones.get(id).map(|x| (*id, x.clone()))).collect(),
                None => BTreeMap::new(),
            },
        }
    }

    pub fn known_below(&mut self, conv: &[u8], ids: &BTreeSet<u64>) -> Known {
        let key = hex::encode(conv);
        let Known { purge_below, deleted, .. } = self.known_deletes(conv, ids);
        let Some(e) = self.m.convs.get(&key) else {
            return Known {
                purge_below,
                deleted,
                ..Default::default()
            };
        };
        let supers: BTreeSet<u64> = ids
            .iter()
            .filter_map(|id| e.pending.get(id))
            .flatten()
            .copied()
            .collect();
        Known {
            purge_below,
            supers: self.read_ids(conv, &supers),
            deleted,
        }
    }

    fn job(&self, conv: &str, block: u64, c: &ChunkRef) -> BlockJob {
        BlockJob {
            path: self.dir.join(&c.file),
            key: self.key.clone(),
            context: chunk_context(&self.uid, conv, block, c.version, &c.file),
            hash: c.hash.clone(),
            block,
            version: c.version,
        }
    }

    /// Drop a failed chunk and everything older so the newer part stays contiguous.
    /// A search may still be reading a file a commit just replaced. Return false if the
    /// failed chunk is no longer current, leaving the replacement and its history alone.
    pub fn bad_block(&mut self, conv: &[u8], block: u64, version: u64) -> bool {
        let key = hex::encode(conv);
        let Some(e) = self.m.convs.get_mut(&key) else { return false };
        if e.chunks.get(&block).is_none_or(|c| c.version != version) {
            return false;
        }
        let gone: Vec<u64> = e.chunks.range(..=block).map(|(b, _)| *b).collect();
        for b in gone {
            if let Some(c) = e.chunks.remove(&b) {
                self.garbage.push(c.file);
            }
        }
        e.lo = (block + 1) * BLOCK;
        e.start = false;
        if e.lo > e.hi || e.chunks.is_empty() {
            self.m.convs.remove(&key);
        }
        true
    }

    /// The records of `conv` with ids in `[from, to]` (in the range), in id order. A chunk
    /// that fails is dropped (see [`Self::bad_block`]) and its records are missing.
    pub fn read(&mut self, conv: &[u8], from: u64, to: u64) -> Vec<Record> {
        let mut out = Vec::new();
        for job in self.jobs(conv, from, to) {
            match job.run() {
                Ok(recs) => out.extend(recs.into_iter().filter(|r| (from..=to).contains(&r.id))),
                Err(e) => {
                    crate::log::failed(module_path!(), "reading a message cache chunk", &e);
                    self.bad_block(conv, job.block, job.version);
                    out.retain(|r| r.id >= (job.block + 1) * BLOCK);
                }
            }
        }
        out.sort_by_key(|r| r.id);
        out
    }

    /// The records of `ids` that are cached.
    pub fn read_ids(&mut self, conv: &[u8], ids: &BTreeSet<u64>) -> Vec<Record> {
        let blocks: BTreeSet<u64> = ids.iter().map(|id| id / BLOCK).collect();
        let mut out = Vec::new();
        for b in blocks {
            out.extend(
                self.read(conv, b * BLOCK, b * BLOCK + BLOCK - 1)
                    .into_iter()
                    .filter(|r| ids.contains(&r.id)),
            );
        }
        out
    }

    /// Apply `changes` and write the chunks they change; `None` if nothing changed. The caller
    /// then saves [`Prepared::generation`] in the vault and calls [`Self::finish`] (or
    /// [`Self::abort`] if it could not).
    pub fn prepare(&mut self, changes: Vec<Change>) -> Result<Option<Prepared>> {
        self.prepare_with(changes, true)
    }

    /// [`Self::prepare`]; without `evict`, a change that would grow the cache past its cap is
    /// not made at all (`None`: nothing is stored, nothing evicted, the full state untouched).
    /// For what the search across all conversations fetches: it fills free space only.
    pub fn prepare_with(&mut self, changes: Vec<Change>, evict: bool) -> Result<Option<Prepared>> {
        if evict {
            return Ok(self.prepare_inner(changes, true, false, false)?.flatten());
        }
        // Without eviction, what does not fit is dropped, but never what removes or replaces
        // cached plaintext (edits, deletes, tombstones, purges): kept aside to apply alone.
        let mut sanitizing: Vec<Change> = changes
            .iter()
            .map(|c| match c {
                Change::Ingest(i) => Change::Ingest(Ingest { sanitize_only: true, ..i.clone() }),
                c => c.clone(),
            })
            .collect();
        let r = self.prepare_inner(changes, false, true, false);
        if !matches!(r, Ok(None)) {
            wipe_changes(&mut sanitizing);
            return Ok(r?.flatten());
        }
        crate::log_debug!("message cache: a search page did not fit; only its changes to cached messages are stored");
        // A message made no longer (in its encoding) may still take more room compressed: if
        // the cache grew past its cap, every message changed is a stub instead (always made).
        let mut strict = sanitizing.clone();
        let r = self.prepare_inner(sanitizing, false, true, false);
        if !matches!(r, Ok(None)) {
            wipe_changes(&mut strict);
            return Ok(r?.flatten());
        }
        crate::log_debug!("message cache: changes to cached messages did not fit; they are stored as stubs");
        Ok(self.prepare_inner(strict, false, false, true)?.flatten())
    }

    /// [`Engine::prepare_with`]; with `fit`, a change that would leave the cache above its cap
    /// and larger than before is refused (`Ok(None)`, its files removed). `strict`: see
    /// [`Work::strict`].
    fn prepare_inner(
        &mut self,
        changes: Vec<Change>,
        evict: bool,
        fit: bool,
        strict: bool,
    ) -> Result<Option<Option<Prepared>>> {
        let before = self.total_bytes(&self.m);
        let mut w = Work {
            eng: self,
            m: self.m.clone(),
            blocks: BTreeMap::new(),
            written: Vec::new(),
            obsolete: Vec::new(),
            changed: false,
            evicted: false,
            strict,
        };
        let r = (|| {
            for c in changes {
                w.apply(c)?;
            }
            w.flush()?;
            if evict {
                w.evict()?;
            }
            w.full_state();
            Ok(())
        })();
        let Work {
            mut m,
            written,
            obsolete,
            changed,
            ..
        } = w;
        if let Err(e) = r {
            self.remove_files(&written);
            return Err(e);
        }
        let after = self.total_bytes(&m);
        if fit && after > self.cap && after > before {
            self.remove_files(&written);
            return Ok(None);
        }
        if !changed && written.is_empty() && obsolete.is_empty() && self.garbage.is_empty() {
            return Ok(Some(None));
        }
        if !written.is_empty()
            && let Err(e) = sync_dir(&self.dir)
        {
            self.remove_files(&written);
            return Err(e);
        }
        m.generation = self.m.generation + 1;
        Ok(Some(Some(Prepared { m, written, obsolete })))
    }

    /// Commit a prepared change once its generation is saved in the vault: write the manifest
    /// and delete the files it no longer names. If the manifest cannot be written the cache is
    /// emptied (its files no longer match the vault).
    pub fn finish(&mut self, p: Prepared) -> Result<()> {
        let sealed = rmp_serde::to_vec_named(&p.m)
            .map_err(|_| cache_err("manifest encoding"))
            .and_then(|plain| {
                let plain = Zeroizing::new(plain);
                seal(&self.key, KIND_MANIFEST, p.m.generation, &manifest_context(&self.uid), &plain)
            });
        let written = sealed.and_then(|data| {
            crate::vault::write_atomic(&self.dir.join(MANIFEST), &data)?;
            Ok(data.len() as u64)
        });
        match written {
            Ok(size) => {
                self.manifest_size = size;
                self.m = p.m;
                let mut gone = p.obsolete;
                gone.append(&mut self.garbage);
                self.remove_files(&gone);
                Ok(())
            }
            Err(e) => {
                self.m = Manifest {
                    generation: p.m.generation,
                    ..Default::default()
                };
                self.manifest_size = 0;
                self.garbage.clear();
                let _ = self.collect_garbage();
                Err(e)
            }
        }
    }

    /// Undo a prepared change that was not committed: delete the files it wrote.
    pub fn abort(&mut self, p: Prepared) {
        self.remove_files(&p.written);
    }

    fn remove_files(&self, names: &[String]) {
        for n in names {
            let _ = std::fs::remove_file(self.dir.join(n));
        }
    }

    fn write_chunk(&self, m: &mut Manifest, conv: &str, block: u64, recs: &BTreeMap<u64, Record>) -> Result<ChunkRef> {
        let file = hex::encode(random_bytes::<16>());
        m.next_version += 1;
        let version = m.next_version;
        let plain = encode_records(recs.values());
        let data = seal(
            &self.key,
            KIND_CHUNK,
            0,
            &chunk_context(&self.uid, conv, block, version, &file),
            &plain,
        )?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let path = self.dir.join(&file);
        let r = opts.open(&path).and_then(|mut f| {
            f.write_all(&data)?;
            f.sync_all()
        });
        if let Err(e) = r {
            let _ = std::fs::remove_file(&path);
            return Err(e.into());
        }
        let live_min_ctime = recs
            .values()
            .filter(|r| r.message().is_some_and(|m| !matches!(m.body, Body::Deleted)))
            .map(|r| r.ctime)
            .min()
            .unwrap_or(i64::MAX);
        Ok(ChunkRef {
            file,
            version,
            size: data.len() as u64,
            hash: hex::encode(sha256(&data)),
            count: recs.len() as u32,
            live_min_ctime,
        })
    }
}

/// What a verified message changes.
enum Op {
    /// An edit (with its new text), reaction or upload of this message.
    Link(u64, Option<Zeroizing<String>>),
    Delete(Vec<u64>),
    /// Delete history below this id.
    History(u64),
}

/// The changes `items` make, in id order (exploding edits and reactions change only exploding
/// messages, which are not stored; deletes always apply).
fn ops(items: &[Item]) -> Vec<(u64, String, Op)> {
    let mut out: Vec<(u64, String, Op)> = items
        .iter()
        .filter_map(|it| {
            let m = it.msg.as_ref().ok()?;
            let op = match &m.body {
                Body::Edit { target, body } => {
                    if it.explode.is_some() {
                        return None;
                    }
                    Op::Link(*target, Some(Zeroizing::new(body.clone())))
                }
                Body::Reaction { target, .. } | Body::AttachmentUploaded { target, .. } => {
                    if it.explode.is_some() {
                        return None;
                    }
                    Op::Link(*target, None)
                }
                Body::Delete { targets } => Op::Delete(targets.clone()),
                Body::DeleteHistory { upto } => Op::History(*upto),
                _ => return None,
            };
            Some((it.id, m.sender_uid.clone(), op))
        })
        .collect();
    out.sort_by_key(|(id, _, _)| *id);
    out
}

/// A chunk loaded for a change.
struct Blk {
    recs: BTreeMap<u64, Record>,
    dirty: bool,
}

/// The state of a [`Engine::prepare`]: a working copy of the manifest and the chunks touched.
struct Work<'a> {
    eng: &'a Engine,
    m: Manifest,
    /// (hex conv, block) -> records.
    blocks: BTreeMap<(String, u64), Blk>,
    written: Vec<String>,
    obsolete: Vec<String>,
    changed: bool,
    /// This change evicted history to stay under the cap.
    evicted: bool,
    /// Sanitizing stores (`Ingest::sanitize_only`) stub every message they change.
    strict: bool,
}

impl Work<'_> {
    fn apply(&mut self, c: Change) -> Result<()> {
        match c {
            Change::Ingest(mut i) => {
                let key = hex::encode(&i.conv);
                let mut r = self.ingest(&key, &i);
                if let Err(e) = &r {
                    // A damaged chunk of this conversation: start it over with this page.
                    crate::log::failed(module_path!(), "updating the message cache", e);
                    self.drop_conv(&key);
                    r = self.ingest(&key, &i);
                }
                i.items.iter_mut().for_each(Item::wipe);
                r?;
            }
            Change::Purge { conv, upto, before_ms } => {
                let key = hex::encode(&conv);
                if let Err(e) = self.purge(&key, upto, before_ms) {
                    crate::log::failed(module_path!(), "updating the message cache", &e);
                    self.drop_conv(&key);
                }
            }
            Change::Unstore { conv, ids } => {
                let key = hex::encode(&conv);
                for id in ids {
                    if let Err(e) = self.invalidate(&key, id) {
                        crate::log::failed(module_path!(), "updating the message cache", &e);
                        self.drop_conv(&key);
                        break;
                    }
                }
            }
            Change::Drop(conv) => {
                let key = hex::encode(conv);
                self.drop_conv(&key);
                self.changed |= self.m.kept.remove(&key).is_some();
            }
            Change::Retain(keep) => {
                let keep: BTreeSet<String> = keep.iter().map(hex::encode).collect();
                let gone: Vec<String> = self.m.convs.keys().filter(|k| !keep.contains(*k)).cloned().collect();
                for k in gone {
                    self.drop_conv(&k);
                }
                let before = self.m.kept.len();
                self.m.kept.retain(|k, _| keep.contains(k));
                self.changed |= self.m.kept.len() != before;
            }
            Change::Clear => {
                let all: Vec<String> = self.m.convs.keys().cloned().collect();
                for k in all {
                    self.drop_conv(&k);
                }
                self.changed |= !std::mem::take(&mut self.m.kept).is_empty();
                self.changed |= std::mem::take(&mut self.m.full_since) != 0;
            }
        }
        Ok(())
    }

    /// Forget a conversation (its files go after the commit; its records loaded here are wiped).
    fn drop_conv(&mut self, key: &str) {
        if let Some(e) = self.m.convs.remove(key) {
            self.obsolete.extend(e.chunks.into_values().map(|c| c.file));
            self.changed = true;
        }
        self.blocks.retain(|(k, _), _| k != key);
    }

    fn entry(&mut self, key: &str) -> Option<&mut ConvEntry> {
        self.m.convs.get_mut(key)
    }

    /// The chunk of `block` (loaded on first use).
    fn block(&mut self, key: &str, block: u64) -> Result<&mut Blk> {
        let k = (key.to_string(), block);
        if !self.blocks.contains_key(&k) {
            let recs = match self.m.convs.get(key).and_then(|e| e.chunks.get(&block)) {
                Some(c) => self.eng.job(key, block, c).run()?.into_iter().map(|r| (r.id, r)).collect(),
                None => BTreeMap::new(),
            };
            self.blocks.insert(k.clone(), Blk { recs, dirty: false });
        }
        Ok(self.blocks.get_mut(&k).expect("inserted"))
    }

    fn record(&mut self, key: &str, id: u64) -> Result<Option<&mut Record>> {
        let in_range = self.m.convs.get(key).is_some_and(|e| (e.lo..=e.hi).contains(&id));
        if !in_range {
            return Ok(None);
        }
        Ok(self.block(key, id / BLOCK)?.recs.get_mut(&id))
    }

    /// Discard a rejected message, and an unloaded target's derived plaintext only when
    /// cache provenance proves that this exact edit by its author supplied that text.
    fn invalidate(&mut self, key: &str, id: u64) -> Result<()> {
        let edit = self.record(key, id)?.and_then(|r| r.edit_of())
            .map(|(target, sender)| (target, sender.to_string()));
        if let Some((target, sender)) = edit {
            let derived = self.record(key, target)?.is_some_and(|r| {
                r.edited_by == id && r.message().is_some_and(|m| {
                    m.sender_uid == sender && matches!(m.body, Body::Text { .. } | Body::Attachment(_))
                })
            });
            if derived && self.record(key, target)?.is_some_and(Record::unstore) {
                self.mark(key, target);
            }
        }
        if self.record(key, id)?.is_some_and(Record::unstore) {
            self.mark(key, id);
        }
        Ok(())
    }

    fn mark(&mut self, key: &str, id: u64) {
        if let Some(b) = self.blocks.get_mut(&(key.to_string(), id / BLOCK)) {
            b.dirty = true;
        }
        self.changed = true;
    }

    /// Pending links dropped at the cap (target -> superseders): those edits and uploads can no
    /// longer be found from their target, so their texts go now. An edit is stripped (a target
    /// arriving later that names it is kept a stub until the edit is fetched again); an upload
    /// becomes a stub fetched again when shown.
    fn forget_links(&mut self, key: &str, dropped: Vec<(u64, Vec<u64>)>) -> Result<()> {
        for (t, supers) in dropped {
            for s in supers {
                let Some(r) = self.record(key, s)? else { continue };
                let changed = match r.message().map(|m| &m.body) {
                    // Not deleted: a stub, fetched again (with its keys and caption) when shown.
                    Some(Body::AttachmentUploaded { target, .. }) if *target == t => r.unstore(),
                    Some(Body::Edit { target, .. }) if *target == t => r.strip(),
                    _ => false,
                };
                if changed {
                    self.mark(key, s);
                }
            }
        }
        Ok(())
    }

    /// Record that `by` changes message `target` (an edit, reaction, upload or refused delete).
    fn link(&mut self, key: &str, target: u64, by: u64) -> Result<()> {
        let Some(e) = self.m.convs.get_mut(key) else { return Ok(()) };
        if target < e.lo {
            let v = e.pending.entry(target).or_default();
            if !v.contains(&by) {
                v.push(by);
            }
            let mut dropped = Vec::new();
            while e.pending.len() > self.eng.max_pending {
                dropped.extend(e.pending.pop_first());
            }
            self.changed = true;
            return self.forget_links(key, dropped);
        }
        if let Some(r) = self.record(key, target)?
            && r.add_super(by)
        {
            self.mark(key, target);
        }
        Ok(())
    }

    /// Apply to record `id` the deletes and edits among its cached superseders (when it
    /// arrives after them, or is fetched again).
    fn reapply(&mut self, key: &str, id: u64) -> Result<()> {
        let tomb = self.m.kept.get(key).and_then(|k| k.tombstones.get(&id)).cloned();
        let Some(r) = self.record(key, id)? else { return Ok(()) };
        if let Some(t) = tomb
            && r.message().is_some_and(|m| t.removes(&m.sender_uid))
        {
            if r.purge() {
                self.mark(key, id);
            }
            return Ok(());
        }
        let Some(r) = self.record(key, id)? else { return Ok(()) };
        let Some(m) = r.message() else { return Ok(()) };
        if matches!(m.body, Body::Deleted) || r.supers.is_empty() {
            return Ok(());
        }
        let (sender, supers, edited_by) = (m.sender_uid.clone(), r.supers.clone(), r.edited_by);
        let editable = r.editable_text().is_some();
        let (mut delete, mut edit): (bool, Option<(u64, Zeroizing<String>)>) = (false, None);
        // The newest authorized edit not applied yet whose text was stripped.
        let mut lost = 0;
        for s in supers {
            let Some(sr) = self.record(key, s)? else { continue };
            let Some(sm) = sr.message() else { continue };
            match &sm.body {
                Body::Delete { targets } if targets.contains(&id) && (sr.admin || sm.sender_uid == sender) => {
                    delete = true;
                }
                Body::Edit { target, .. } if *target == id && sr.stripped && sm.sender_uid == sender && s > edited_by => {
                    lost = lost.max(s);
                }
                Body::Edit { target, body }
                    if *target == id
                        && !sr.stripped
                        && sm.sender_uid == sender
                        && s > edited_by
                        && edit.as_ref().is_none_or(|(e, _)| s > *e) =>
                {
                    edit = Some((s, Zeroizing::new(body.clone())));
                }
                _ => {}
            }
        }
        let r = self.record(key, id)?.expect("present");
        let changed = if delete {
            r.purge()
        } else if editable && edit.as_ref().is_none_or(|(e, _)| lost > *e) && lost > 0 {
            // Its newest edit has no text here (the copy from the server has it): rather than
            // store the original text as if it were current, it stays a stub fetched again
            // (with that edit) when shown.
            r.unstore()
        } else if let Some((by, text)) = edit {
            r.set_edit(by, &sender, &text)
        } else {
            false
        };
        if changed {
            self.mark(key, id);
        }
        Ok(())
    }

    /// Keep the text of the cached edits of message `t` only while it is needed
    /// (`docs/protocol/cache.md` §3.2): while an edit is the newest one by its sender and the
    /// target is not cached (below the range, or a stub to fetch again), so it can be applied
    /// when the target arrives. Once the target is cached, its newest authorized edit is
    /// applied to it, so no edit of it keeps its text; nor does any edit of a deleted target.
    /// `batch`: edits of `t` just stored (an edit of a target the range holds no record of is
    /// linked nowhere).
    fn settle(&mut self, key: &str, t: u64, batch: &[u64]) -> Result<()> {
        let Some(lo) = self.m.convs.get(key).map(|e| e.lo) else { return Ok(()) };
        let kept = self.m.kept.get(key);
        let purged = kept.is_some_and(|k| t < k.purge_below);
        let tomb = kept.and_then(|k| k.tombstones.get(&t)).cloned();
        let mut ids: BTreeSet<u64> = batch.iter().copied().collect();
        // `None`: the target is not known here (its edits may still apply to it).
        let mut target: Option<(bool, u64)> = None;
        if t < lo {
            ids.extend(self.m.convs.get(key).and_then(|e| e.pending.get(&t)).into_iter().flatten());
        } else {
            match self.record(key, t)? {
                // In the range without a record: the server has no such message.
                None => target = Some((true, 0)),
                Some(r) => {
                    ids.extend(r.supers.iter().copied());
                    target = r.message().map(|m| (matches!(m.body, Body::Deleted), r.edited_by));
                }
            }
        }
        // The edit whose text the target holds was deleted since (only its sender can):
        // that text goes, and the target is fetched (and its edits applied) again when shown.
        if let Some((false, applied)) = target
            && applied > 0
            && self.record(key, applied)?.is_some_and(|r| r.is_deleted())
        {
            let deleted = self.edit_deleted(key, applied)?;
            let r = self.record(key, t)?.expect("present");
            r.unstore();
            if deleted {
                // This edit is really gone: the remaining older edits, if any, now define
                // what must accompany a fetched original. Mere body absence never does.
                r.edited_by = 0;
            }
            self.mark(key, t);
            target = None;
        }
        let gone = purged || target.is_some_and(|(deleted, _)| deleted);
        // Edits of `t` with their senders, newest first; uploads of it.
        let mut edits: Vec<(u64, String)> = Vec::new();
        let mut uploads: Vec<(u64, String)> = Vec::new();
        for &id in &ids {
            let Some(r) = self.record(key, id)? else { continue };
            match r.message().map(|m| (&m.body, &m.sender_uid)) {
                Some((Body::AttachmentUploaded { target: g, .. }, sender)) if *g == t => {
                    uploads.push((id, sender.clone()))
                }
                _ => {
                    if let Some((g, sender)) = r.edit_of()
                        && g == t
                    {
                        edits.push((id, sender.to_string()));
                    }
                }
            }
        }
        edits.sort_by_key(|(id, _)| std::cmp::Reverse(*id));
        // A known delete that removes the target if `sender` wrote it (if they did not, what
        // they change never applies either).
        let deleted_for = |sender: &str| tomb.as_ref().is_some_and(|x| x.admin || x.senders.contains(sender));
        let mut newest_of: BTreeSet<String> = BTreeSet::new();
        for (id, sender) in edits {
            let newest = newest_of.insert(sender.clone());
            let needed = target.is_none() && !gone && newest && !deleted_for(&sender);
            if !needed && let Some(r) = self.record(key, id)? && r.strip() {
                self.mark(key, id);
            }
        }
        // A deleted attachment's uploads go too (also while it is not cached, as its edits);
        // an edited one's uploads lose their caption (the edited caption is shown over them).
        let edited = target.is_some_and(|(deleted, applied)| !deleted && applied > 0);
        for (id, sender) in uploads {
            let Some(r) = self.record(key, id)? else { continue };
            let changed = if gone || (target.is_none() && deleted_for(&sender)) {
                r.purge()
            } else if edited
                && let Kind::Msg(m) = &mut r.kind
                && let Body::AttachmentUploaded { attachment, .. } = &mut m.body
                && !attachment.object.title.is_empty()
            {
                attachment.object.title.zeroize();
                true
            } else {
                false
            };
            if changed {
                self.mark(key, id);
            }
        }
        Ok(())
    }

    /// Proof that an applied edit was deleted, independent of whether the server currently
    /// serves its body. Privacy tombstones and history-delete marks survive invalidation.
    fn edit_deleted(&mut self, key: &str, id: u64) -> Result<bool> {
        if self.m.kept.get(key).is_some_and(|k| {
            id < k.purge_below || k.tombstones.get(&id).is_some_and(|t| t.admin)
        }) {
            return Ok(true);
        }
        let sender = self.record(key, id)?.and_then(|r| r.message()).map(|m| m.sender_uid.clone());
        Ok(sender.is_some_and(|sender| self.m.kept.get(key).is_some_and(|k| {
            k.tombstones.get(&id).is_some_and(|t| t.removes(&sender))
        })))
    }

    /// Remember that a delete from `sender` (`admin`: with the rights to remove others'
    /// messages) removes `target`. A claim on a cached message that its sender may not make is
    /// not kept; any claim that may is (one per deleter, so a false claim never hides the
    /// author's).
    fn tombstone(&mut self, key: &str, target: u64, sender: &str, admin: bool) -> Result<()> {
        if !admin
            && let Some(r) = self.record(key, target)?
            && let Some(m) = r.message()
            && m.sender_uid != sender
        {
            return Ok(());
        }
        let k = self.m.kept.entry(key.to_string()).or_default();
        let t = k.tombstones.entry(target).or_default();
        if t.admin || (!admin && t.senders.contains(sender)) {
            return Ok(());
        }
        if admin {
            t.admin = true;
            t.senders.clear();
        } else if t.senders.len() >= MAX_CLAIMS {
            // Too many claims to keep: never store the target again.
            k.floor = k.floor.max(target + 1);
        } else {
            t.senders.insert(sender.to_string());
        }
        while k.tombstones.len() > MAX_TOMBSTONES {
            if let Some((dropped, _)) = k.tombstones.pop_first() {
                k.floor = k.floor.max(dropped + 1);
            }
        }
        self.changed = true;
        Ok(())
    }

    fn tombstones(&mut self, key: &str, i: &Ingest) -> Result<()> {
        for (id, sender, op) in ops(&i.items) {
            if let Op::Delete(targets) = op {
                for t in targets {
                    self.tombstone(key, t, &sender, i.admin.contains(&id))?;
                }
            }
        }
        Ok(())
    }

    /// Raise the conversation's purge mark (kept apart from its range: eviction does not
    /// forget it).
    fn raise_purge(&mut self, key: &str, upto: u64) -> u64 {
        let k = self.m.kept.entry(key.to_string()).or_default();
        if upto > k.purge_below {
            k.purge_below = upto;
            self.changed = true;
        }
        let below = k.purge_below;
        if let Some(e) = self.m.convs.get_mut(key)
            && e.purge_below < below
        {
            e.purge_below = below;
            self.changed = true;
        }
        below
    }

    fn ingest(&mut self, key: &str, i: &Ingest) -> Result<()> {
        let strict = self.strict;
        // Every delete is remembered (for a conversation the cache holds or held), wherever
        // its target is.
        // Nothing below the floor is stored.
        let (floor, kept_purge) = self.m.kept.get(key).map_or((0, 0), |k| (k.floor, k.purge_below));
        let mut recs: BTreeMap<u64, Record> = i
            .items
            .iter()
            .filter(|it| it.id > 0 && it.id >= floor)
            .map(|it| (it.id, Record::from_item(it)))
            .collect();
        let covered = i
            .covered
            .filter(|_| !i.sanitize_only)
            .and_then(|(a, b, s)| (b >= floor).then_some((a.max(floor), b, s && a >= floor)));
        // Where the cached range goes.
        let old = self.m.convs.get(key).map(|e| (e.lo, e.hi, e.start));
        match (old, covered) {
            (None, Some((lo, hi, start))) if lo <= hi => {
                self.m.convs.insert(
                    key.to_string(),
                    ConvEntry {
                        lo,
                        hi,
                        start,
                        purge_below: kept_purge,
                        last_access: chat::now_ms(),
                        ..Default::default()
                    },
                );
                self.changed = true;
            }
            (None, _) => {}
            (Some((lo, hi, start)), Some((a, b, s))) if a <= b => {
                if a <= hi.saturating_add(1) && b.saturating_add(1) >= lo {
                    let e = self.entry(key).expect("present");
                    e.lo = lo.min(a);
                    e.hi = hi.max(b);
                    e.start = match a.cmp(&lo) {
                        std::cmp::Ordering::Less => s,
                        std::cmp::Ordering::Equal => start || s,
                        std::cmp::Ordering::Greater => start,
                    };
                    self.changed = true;
                } else if b > hi {
                    // Newer than the range with a gap: what is cached may miss changes made in
                    // the gap. Start over from this page (use statistics are kept).
                    let mut e = self.m.convs.remove(key).expect("present");
                    self.obsolete.extend(std::mem::take(&mut e.chunks).into_values().map(|c| c.file));
                    self.blocks.retain(|(k, _), _| k != key);
                    e.pending.clear();
                    (e.lo, e.hi, e.start, e.purged) = (a, b, s, 0);
                    e.purge_below = e.purge_below.max(kept_purge);
                    self.m.convs.insert(key.to_string(), e);
                    self.changed = true;
                }
            }
            (Some(_), Some(_)) => {}
            (Some(_), None) if i.sanitize_only => {}
            (Some((_, hi, _)), None) => {
                let mut top = hi;
                for id in recs.keys() {
                    if *id == top + 1 {
                        top = *id;
                    }
                }
                if top != hi {
                    self.entry(key).expect("present").hi = top;
                    self.changed = true;
                }
            }
        }
        if self.m.convs.contains_key(key) && !self.m.kept.contains_key(key) {
            // Cached now: what becomes known of its deletions is kept from here on, even
            // after the whole conversation is evicted.
            self.m.kept.insert(key.to_string(), Kept::default());
            self.changed = true;
        }
        let Some((lo, hi, purge_below)) = self.m.convs.get(key).map(|e| (e.lo, e.hi, e.purge_below)) else {
            if self.m.kept.contains_key(key) {
                // Not cached now, but it was: its deletes and history deletes are still kept.
                self.tombstones(key, i)?;
                for (id, _, op) in ops(&i.items) {
                    if let Op::History(upto) = op
                        && i.admin.contains(&id)
                    {
                        self.raise_purge(key, upto);
                    }
                }
            }
            return Ok(());
        };
        // Store what is in the range.
        let ids: Vec<u64> = recs.keys().copied().filter(|id| (lo..=hi).contains(id)).collect();
        // Failure stubs retain the applied edit whose derived plaintext was removed.
        let mut required_edits = BTreeMap::new();
        for id in &ids {
            let mut r = recs.remove(id).expect("listed");
            if let Some(p) = self.entry(key).and_then(|e| e.pending.remove(id)) {
                p.into_iter().for_each(|s| {
                    r.add_super(s);
                });
            }
            if let Some(s) = i.server_supers.get(id) {
                s.iter().filter(|s| (lo..=hi).contains(*s)).for_each(|s| {
                    r.add_super(*s);
                });
            }
            if *id < purge_below {
                r.purge();
            }
            r.admin = i.admin.contains(id);
            let sanitize = i.sanitize_only;
            let blk = self.block(key, id / BLOCK)?;
            let room = blk.recs.get(id).map_or_else(|| Zeroizing::new(Vec::new()), Record::encoded);
            match blk.recs.remove(id) {
                // A verified message is not replaced by a (maybe transient) failure.
                Some(mut old) if matches!(old.kind, Kind::Msg(_)) && !matches!(r.kind, Kind::Msg(_)) => {
                    old.supers.append(&mut r.supers);
                    old.supers.sort_unstable();
                    old.supers.dedup();
                    if sanitize {
                        old.fit(&room, strict);
                    }
                    blk.recs.insert(*id, old);
                }
                Some(mut old) => {
                    if matches!(old.kind, Kind::Failed) && old.edited_by > 0 {
                        required_edits.insert(*id, old.edited_by);
                    }
                    for s in &old.supers {
                        r.add_super(*s);
                    }
                    r.admin |= old.admin;
                    if matches!(r.kind, Kind::Failed) {
                        r.edited_by = r.edited_by.max(old.edited_by);
                    }
                    // What was applied stays applied: a deleted message stays deleted, an edited
                    // one keeps its newest edit's text (the server's copy is the original).
                    if old.is_deleted() {
                        r.purge();
                    } else if old.edited_by > r.edited_by
                        && let (Kind::Msg(o), Kind::Msg(n)) = (&mut old.kind, &mut r.kind)
                    {
                        std::mem::swap(&mut o.body, &mut n.body);
                        r.edited_by = old.edited_by;
                    }
                    if sanitize {
                        r.fit(&room, strict);
                    }
                    blk.recs.insert(*id, r);
                }
                None => {
                    if sanitize {
                        r.fit(&room, strict);
                    }
                    blk.recs.insert(*id, r);
                }
            }
            self.mark(key, *id);
        }
        // Every delete is remembered (with what was just stored known), wherever its target is.
        self.tombstones(key, i)?;
        let stored: BTreeSet<u64> = ids.iter().copied().collect();
        // Make new verified edit links visible before reapplying cached ones. Otherwise a
        // stripped older edit can make the original a stub before a newer valid edit in
        // this very batch gets its chance to replace it.
        for (id, _, op) in ops(&i.items) {
            if stored.contains(&id) && let Op::Link(target, _) = op {
                self.link(key, target, id)?;
            }
        }
        // Known changes of what was just stored (its superseders already cached) apply now.
        for id in &ids {
            self.reapply(key, *id)?;
        }
        // Apply what the new messages change, stored or not, in id order.
        // Messages whose edits may have to give up their text (see `settle`): what was stored
        // with superseders, the targets of edits and deletes, and of deleted edits.
        let mut settle: BTreeSet<u64> = BTreeSet::new();
        for id in &ids {
            if self.record(key, *id)?.is_some_and(|r| !r.supers.is_empty()) {
                settle.insert(*id);
            }
        }
        let mut history = false;
        for (id, sender, op) in ops(&i.items) {
            let here = stored.contains(&id);
            match op {
                Op::Link(target, edit) => {
                    if here {
                        self.link(key, target, id)?;
                    }
                    if edit.is_some() || here {
                        settle.insert(target);
                    }
                    // An edit replaces the text it edits (as Go's storage does): the words
                    // edited away do not stay on disk. Only the newest edit by the author.
                    if let Some(new) = edit
                        && let Some(r) = self.record(key, target)?
                    {
                        let room = r.encoded();
                        if r.set_edit(id, &sender, &new) {
                            // The edited-away words go either way; a longer text that may
                            // not grow the cache leaves a stub.
                            if i.sanitize_only {
                                r.fit(&room, strict);
                            }
                            self.mark(key, target);
                        }
                    }
                }
                Op::Delete(targets) => {
                    for t in targets {
                        settle.insert(t);
                        if let Some((g, _)) = self.record(key, t)?.and_then(|r| r.edit_of()) {
                            settle.insert(g);
                        }
                        let admin = i.admin.contains(&id);
                        let purged = match self.record(key, t)? {
                            Some(r) => match r.message() {
                                Some(m) if admin || m.sender_uid == sender => {
                                    r.purge();
                                    true
                                }
                                _ => false,
                            },
                            None => false,
                        };
                        if purged {
                            self.mark(key, t);
                        } else if here {
                            self.link(key, t, id)?;
                        }
                    }
                }
                Op::History(upto) => {
                    let below = self.entry(key).expect("present").purge_below;
                    if i.admin.contains(&id) && upto > below {
                        self.raise_purge(key, upto);
                        history = true;
                    }
                }
            }
        }
        if history {
            self.purge(key, 0, None)?;
        }
        // Edits and uploads just stored, by target (one whose target has no record is linked
        // nowhere).
        let mut batch: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (id, _, op) in ops(&i.items) {
            if let Op::Link(target, _) = op
                && stored.contains(&id)
            {
                batch.entry(target).or_default().push(id);
            }
        }
        for t in settle {
            self.settle(key, t, batch.get(&t).map_or(&[], Vec::as_slice))?;
        }
        for (id, required) in required_edits {
            // Deleting that edit with proof permits the same fallback as a normal refetch.
            // A server simply omitting its body is not such proof.
            let deleted = self.edit_deleted(key, required)?;
            let Some(r) = self.record(key, id)? else { continue };
            if !deleted && !r.is_deleted() && r.edited_by < required {
                r.unstore();
                r.edited_by = required;
                self.mark(key, id);
            }
        }
        Ok(())
    }

    /// Purge below `upto` (and below the conversation's history-delete mark), and messages
    /// sent before `before_ms`.
    fn purge(&mut self, key: &str, upto: u64, before_ms: Option<i64>) -> Result<()> {
        if !self.m.convs.contains_key(key) && !self.m.kept.contains_key(key) {
            return Ok(());
        }
        self.raise_purge(key, upto);
        let Some(e) = self.m.convs.get_mut(key) else { return Ok(()) };
        let (from, to) = (e.purged.max(e.lo), e.purge_below.min(e.hi.saturating_add(1)));
        let mut blocks: BTreeSet<u64> = if from < to {
            e.chunks.range(from / BLOCK..=(to - 1) / BLOCK).map(|(b, _)| *b).collect()
        } else {
            BTreeSet::new()
        };
        if let Some(t) = before_ms {
            blocks.extend(e.chunks.iter().filter(|(_, c)| c.live_min_ctime < t).map(|(b, _)| *b));
        }
        // Blocks loaded or written in this change and not flushed yet (not in the manifest).
        let (lo_b, hi_b) = (from / BLOCK, to.saturating_sub(1) / BLOCK);
        blocks.extend(
            self.blocks
                .keys()
                .filter(|(k, b)| k == key && (before_ms.is_some() || (from < to && (lo_b..=hi_b).contains(b))))
                .map(|(_, b)| *b),
        );
        let below = e.purge_below;
        if e.purged < below {
            e.purged = below;
            self.changed = true;
        }
        // Edits of messages below the mark that are not cached lose their text too.
        let mut settle: Vec<u64> = e.pending.range(..below).map(|(t, _)| *t).collect();
        for b in blocks {
            let blk = self.block(key, b)?;
            let mut any = false;
            for r in blk.recs.values_mut() {
                let old = before_ms.is_some_and(|t| r.ctime < t);
                if (r.id < below || old) && r.purge() {
                    any = true;
                    if !r.supers.is_empty() {
                        settle.push(r.id);
                    }
                }
            }
            if any {
                blk.dirty = true;
                self.changed = true;
            }
        }
        for t in settle {
            self.settle(key, t, &[])?;
        }
        Ok(())
    }

    /// Write the changed chunks under fresh names.
    fn flush(&mut self) -> Result<()> {
        let dirty: Vec<(String, u64)> = self
            .blocks
            .iter()
            .filter(|(_, b)| b.dirty)
            .map(|(k, _)| k.clone())
            .collect();
        for (key, block) in dirty {
            let blk = self.blocks.get_mut(&(key.clone(), block)).expect("listed");
            blk.dirty = false;
            let Some(e) = self.m.convs.get(&key) else { continue };
            let (lo, hi) = (e.lo, e.hi);
            blk.recs.retain(|id, _| (lo..=hi).contains(id));
            let old = self.m.convs.get_mut(&key).expect("present").chunks.remove(&block);
            if let Some(c) = old {
                self.obsolete.push(c.file);
            }
            if blk.recs.is_empty() {
                continue;
            }
            let c = self.eng.write_chunk(&mut self.m, &key, block, &blk.recs)?;
            self.written.push(c.file.clone());
            self.m.convs.get_mut(&key).expect("present").chunks.insert(block, c);
            self.changed = true;
        }
        // A range whose chunks are all gone holds nothing.
        let empty: Vec<String> = self
            .m
            .convs
            .iter()
            .filter(|(_, e)| e.chunks.is_empty() && e.pending.is_empty())
            .map(|(k, _)| k.clone())
            .collect();
        for k in empty {
            self.m.convs.remove(&k);
            self.changed = true;
        }
        Ok(())
    }

    /// Evict until the cap's low-water mark: history chunks by GDSF priority, oldest first
    /// within a conversation, never a conversation's newest [`PROTECTED_BLOCKS`]; then, if that
    /// is not enough, whole conversations, least recently used first.
    fn evict(&mut self) -> Result<()> {
        let cap = self.eng.cap;
        if self.eng.total_bytes(&self.m) <= cap {
            return Ok(());
        }
        let target = cap / 100 * LOW_WATER_PERCENT;
        // Rounds: evicting can give edits their text back (rewritten chunks that grow), so
        // after writing them the sizes are checked again.
        loop {
            let evicted = self.evict_round(target)?;
            if evicted {
                self.evicted = true;
                if self.m.full_since == 0 {
                    self.m.full_since = chat::now_ms().max(1);
                    self.changed = true;
                }
            }
            // Edits that got their text back (their targets were evicted).
            self.flush()?;
            if !evicted || self.eng.total_bytes(&self.m) <= target {
                return Ok(());
            }
        }
    }

    /// A full cache stops being full once it holds less than [`FULL_CLEAR_PERCENT`] of the cap
    /// (after the cap was raised, conversations were left, ...), in a change that evicted
    /// nothing. Eviction leaves it at 90%, so it does not flip back and forth as it fills up
    /// again.
    fn full_state(&mut self) {
        if self.m.full_since > 0
            && !self.evicted
            && u128::from(self.eng.total_bytes(&self.m)) * 100 < u128::from(self.eng.cap) * u128::from(FULL_CLEAR_PERCENT)
        {
            self.m.full_since = 0;
            self.changed = true;
        }
    }

    /// Evict until the manifest's sizes are at most `target` (or nothing is left to evict).
    /// Returns whether anything was evicted.
    fn evict_round(&mut self, target: u64) -> Result<bool> {
        let mut evicted = false;
        while self.eng.total_bytes(&self.m) > target {
            let mut best: Option<(f64, String, u64)> = None;
            for (k, e) in &self.m.convs {
                let (Some((&first, c)), Some(&last)) = (e.chunks.first_key_value(), e.chunks.keys().last()) else {
                    continue;
                };
                if first + PROTECTED_BLOCKS > last {
                    continue;
                }
                let kib = (c.size as f64 / 1024.0).max(1.0);
                let h = e.base + f64::from(e.freq.max(1)) * f64::from(c.count.max(1)) / kib;
                if best.as_ref().is_none_or(|(bh, _, _)| h < *bh) {
                    best = Some((h, k.clone(), first));
                }
            }
            match best {
                Some((h, key, block)) => {
                    self.m.l = self.m.l.max(h);
                    self.evict_block(&key, block)?;
                    evicted = true;
                }
                None => {
                    let lru = self
                        .m
                        .convs
                        .iter()
                        .min_by_key(|(_, e)| e.last_access)
                        .map(|(k, _)| k.clone());
                    match lru {
                        Some(k) => {
                            self.drop_conv(&k);
                            evicted = true;
                        }
                        None => break,
                    }
                }
            }
        }
        Ok(evicted)
    }

    /// Drop the oldest chunk of a conversation; links from newer messages to its messages are
    /// kept as pending (they apply again if the messages are fetched later). An evicted message
    /// that holds the text of a newer cached edit gives it back to that edit's record: the
    /// edit is needed again to show the message when it is fetched from the server.
    fn evict_block(&mut self, key: &str, block: u64) -> Result<()> {
        let recs: Vec<Record> = match self.blocks.remove(&(key.to_string(), block)) {
            Some(b) => b.recs.into_values().collect(),
            None => match self.m.convs.get(key).and_then(|e| e.chunks.get(&block)) {
                Some(c) => self.eng.job(key, block, c).run().unwrap_or_default(),
                None => Vec::new(),
            },
        };
        let restore: Vec<(u64, u64, Zeroizing<String>)> = recs
            .iter()
            .filter(|r| r.edited_by >= (block + 1) * BLOCK)
            .filter_map(|r| Some((r.id, r.edited_by, Zeroizing::new(r.editable_text()?.to_string()))))
            .collect();
        let recs: Vec<(u64, Vec<u64>)> = recs.iter().map(|r| (r.id, r.supers.clone())).collect();
        let Some(e) = self.m.convs.get_mut(key) else { return Ok(()) };
        if let Some(c) = e.chunks.remove(&block) {
            self.obsolete.push(c.file);
        }
        e.lo = (block + 1) * BLOCK;
        e.start = false;
        for (id, supers) in recs {
            let s: Vec<u64> = supers.into_iter().filter(|s| *s >= e.lo).collect();
            if !s.is_empty() {
                e.pending.insert(id, s);
            }
        }
        let mut dropped = Vec::new();
        while e.pending.len() > self.eng.max_pending {
            dropped.extend(e.pending.pop_first());
        }
        if e.lo > e.hi || e.chunks.is_empty() {
            self.m.convs.remove(key);
        }
        self.changed = true;
        for (target, by, text) in restore {
            if let Some(r) = self.record(key, by).ok().flatten()
                && r.stripped
                && r.edit_of().is_some_and(|(g, _)| g == target)
                && let Kind::Msg(m) = &mut r.kind
                && let Body::Edit { body, .. } = &mut m.body
            {
                body.push_str(&text);
                r.stripped = false;
                self.mark(key, by);
            }
        }
        self.forget_links(key, dropped)
    }
}

/// An open cache shared by the client: `None` once closed (locked, turned off or cleared).
#[derive(Default)]
pub struct Cache {
    engine: std::sync::Mutex<Option<Engine>>,
}

impl Cache {
    pub fn new(engine: Engine) -> Cache {
        Cache {
            engine: std::sync::Mutex::new(Some(engine)),
        }
    }

    /// Run `f` on the open engine.
    pub fn with<T>(&self, f: impl FnOnce(&mut Engine) -> Result<T>) -> Result<T> {
        let mut g = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_mut() {
            Some(e) => f(e),
            None => Err(cache_err("closed")),
        }
    }

    pub fn is_open(&self) -> bool {
        self.engine.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Drop the key and the manifest from memory.
    pub fn close(&self) {
        self.engine.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

#[cfg(test)]
mod tests;
