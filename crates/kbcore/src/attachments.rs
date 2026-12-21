//! Chat attachments (`go/chat/attachments`, `go/chat/s3`).
//!
//! An attachment is a file encrypted with fresh per-asset keys using signencrypt (1 MiB chunks,
//! each secretboxed and signed by a one-time Ed25519 key, prefix `Keybase-Chat-Attachment-1`),
//! uploaded to S3 with requests signed by the chat server (`s3Sign`), and announced by an
//! ATTACHMENT message whose signed and encrypted body carries the [`Asset`]: where the
//! ciphertext lives, its keys, nonce and hashes. Images also get a preview asset (a thumbnail
//! of at most 640x640) uploaded the same way.
//!
//! Downloads verify everything Go does: every chunk's signature under the asset's verify key
//! (from the verified message body), chunk order and the terminal chunk (no truncation), the
//! SHA-256 of the whole ciphertext (`encHash`) and, when present, of the plaintext (`ptHash`).
//! Plaintext only goes to the caller's sink (memory or the file the user chose).

use crate::chat::{CHUNK, PACKET, chunk_nonce, signencrypt_input};
use crate::crypto::{SigningKey, random_bytes, secretbox_open, secretbox_seal};
use crate::error::{Error, Result, decode_err};
use crate::msgpack::{self, Value};
use crate::rpc::{CALL_TIMEOUT, Rpc};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// `kbcrypto.SignaturePrefixChatAttachment`.
pub const SIGN_PREFIX: &[u8] = b"Keybase-Chat-Attachment-1";
/// The constant nonce of old assets without a stored nonce (`nonceConst`, "kbchatattachment").
const NONCE_CONST: [u8; 16] = *b"kbchatattachment";
/// Above this ciphertext size uploads go through the S3 multipart API, in parts of this size
/// (`minMultiSize`, `blockSize`).
const MIN_MULTI: u64 = 5 * 1024 * 1024;
const BLOCK: usize = 5 * 1024 * 1024;
/// S3 allows at most 10000 parts.
const MAX_PARTS: u64 = 10_000;
/// Parts in flight at once (Go uses up to 10; each holds a 5 MiB block in memory).
const PARALLEL_PARTS: usize = 4;
/// Full file uploads at once, across conversations and clients in this process. The
/// client acquires a slot before refreshing the conversation and holds it through posting.
const MAX_FILE_UPLOADS: usize = 2;
static FILE_UPLOADS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_FILE_UPLOADS);

/// Share an admitted upload with blocking preprocessing, which can outlive its async caller.
#[derive(Clone)]
pub(crate) struct UploadSlot {
    _permit: Arc<tokio::sync::SemaphorePermit<'static>>,
}

pub(crate) async fn upload_slot() -> Result<UploadSlot> {
    Ok(UploadSlot {
        _permit: Arc::new(FILE_UPLOADS.acquire().await.map_err(att_err)?),
    })
}

/// Preview thumbnails fit in this box (`previewImageWidth`/`Height`).
const PREVIEW_SIZE: u32 = 640;
/// Multi-frame GIFs below this size are their own preview (`previewGIF`).
const GIF_RAW_PREVIEW: usize = 10 * 1024 * 1024;
/// Largest preview asset we fetch into memory.
pub const MAX_PREVIEW_BYTES: i64 = 32 * 1024 * 1024;
/// Largest file we decode to make a preview.
const MAX_PREVIEW_SOURCE: u64 = 64 * 1024 * 1024;
/// Images larger than this (either side) are not decoded.
const MAX_IMAGE_SIDE: u32 = 16384;
const MAX_IMAGE_ALLOC: u64 = 512 * 1024 * 1024;
/// Decoded previews for display are scaled down to fit this box.
const MAX_DISPLAY_SIDE: u32 = 1280;
/// Pixel memory for decoding one received image for display (previews are at most 640x640).
pub const MAX_DISPLAY_ALLOC: u64 = 64 * 1024 * 1024;

const S3_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// No progress for this long fails a transfer.
const S3_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Upper bound for one part or single-object request.
const S3_REQUEST_TIMEOUT: Duration = Duration::from_secs(600);
const S3_ATTEMPTS: usize = 3;

pub(crate) fn att_err(m: impl fmt::Display) -> Error {
    decode_err(format!("attachment: {m}"))
}

// ---------------------------------------------------------------------------------------------
// Value helpers (go-codec: missing and nil are the same)

fn field<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    msgpack::get(v, k).filter(|v| !v.is_nil())
}
fn bytes(v: &Value, k: &str) -> Vec<u8> {
    match field(v, k) {
        Some(Value::Binary(b)) => b.clone(),
        Some(Value::String(s)) => s.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}
fn int(v: &Value, k: &str) -> i64 {
    field(v, k).and_then(Value::as_i64).unwrap_or(0)
}
fn string(v: &Value, k: &str) -> String {
    field(v, k)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn bin_or_nil(b: &[u8]) -> Value {
    if b.is_empty() {
        Value::Nil
    } else {
        msgpack::bin(b.to_vec())
    }
}

// ---------------------------------------------------------------------------------------------
// Asset and MessageAttachment (chat1.Asset, chat1.MessageAttachment)

/// `chat1.AssetMetadata`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Metadata {
    #[default]
    None,
    Image {
        width: i64,
        height: i64,
    },
    Video {
        width: i64,
        height: i64,
        duration_ms: i64,
        is_audio: bool,
    },
}

impl Metadata {
    fn from_value(v: Option<&Value>) -> Metadata {
        let Some(v) = v else { return Metadata::None };
        match int(v, "assetType") {
            1 => field(v, "image").map_or(Metadata::None, |i| Metadata::Image {
                width: int(i, "width"),
                height: int(i, "height"),
            }),
            2 => field(v, "video").map_or(Metadata::None, |i| Metadata::Video {
                width: int(i, "width"),
                height: int(i, "height"),
                duration_ms: int(i, "durationMs"),
                is_audio: field(i, "isAudio")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            }),
            _ => Metadata::None,
        }
    }

    fn to_value(&self) -> Value {
        match *self {
            Metadata::None => msgpack::map([("assetType", Value::from(0))]),
            Metadata::Image { width, height } => msgpack::map([
                ("assetType", Value::from(1)),
                (
                    "image",
                    msgpack::map([
                        ("width", Value::from(width)),
                        ("height", Value::from(height)),
                        ("audioAmps", Value::Nil),
                    ]),
                ),
            ]),
            Metadata::Video {
                width,
                height,
                duration_ms,
                is_audio,
            } => msgpack::map([
                ("assetType", Value::from(2)),
                (
                    "video",
                    msgpack::map([
                        ("width", Value::from(width)),
                        ("height", Value::from(height)),
                        ("durationMs", Value::from(duration_ms)),
                        ("isAudio", Value::from(is_audio)),
                    ]),
                ),
            ]),
        }
    }

    /// Width and height, if known.
    pub fn dims(&self) -> Option<(i64, i64)> {
        match *self {
            Metadata::Image { width, height } | Metadata::Video { width, height, .. }
                if width > 0 && height > 0 =>
            {
                Some((width, height))
            }
            _ => None,
        }
    }
}

/// `chat1.Asset`: one encrypted object in S3. `key` is the asset's secret key.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Asset {
    pub filename: String,
    pub region: String,
    pub endpoint: String,
    pub bucket: String,
    pub path: String,
    /// Ciphertext size.
    pub size: i64,
    pub mime_type: String,
    pub enc_hash: Vec<u8>,
    pub pt_hash: Vec<u8>,
    pub key: Vec<u8>,
    pub verify_key: Vec<u8>,
    pub title: String,
    pub nonce: Vec<u8>,
    pub metadata: Metadata,
    pub tag: i64,
}

impl fmt::Debug for Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Asset")
            .field("filename", &self.filename)
            .field("bucket", &self.bucket)
            .field("path", &self.path)
            .field("size", &self.size)
            .field("mime_type", &self.mime_type)
            .field("title", &self.title)
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl Asset {
    pub fn from_value(v: &Value) -> Asset {
        Asset {
            filename: string(v, "filename"),
            region: string(v, "region"),
            endpoint: string(v, "endpoint"),
            bucket: string(v, "bucket"),
            path: string(v, "path"),
            size: int(v, "size"),
            mime_type: string(v, "mimeType"),
            enc_hash: bytes(v, "encHash"),
            pt_hash: bytes(v, "ptHash"),
            key: bytes(v, "key"),
            verify_key: bytes(v, "verifyKey"),
            title: string(v, "title"),
            nonce: bytes(v, "nonce"),
            metadata: Metadata::from_value(field(v, "metadata")),
            tag: int(v, "tag"),
        }
    }

    /// Every field, as go-codec writes the struct (nil for empty byte slices).
    pub fn to_value(&self) -> Value {
        msgpack::map([
            ("filename", Value::from(self.filename.as_str())),
            ("region", Value::from(self.region.as_str())),
            ("endpoint", Value::from(self.endpoint.as_str())),
            ("bucket", Value::from(self.bucket.as_str())),
            ("path", Value::from(self.path.as_str())),
            ("size", Value::from(self.size)),
            ("mimeType", Value::from(self.mime_type.as_str())),
            ("encHash", bin_or_nil(&self.enc_hash)),
            ("ptHash", bin_or_nil(&self.pt_hash)),
            ("key", bin_or_nil(&self.key)),
            ("verifyKey", bin_or_nil(&self.verify_key)),
            ("title", Value::from(self.title.as_str())),
            ("nonce", bin_or_nil(&self.nonce)),
            ("metadata", self.metadata.to_value()),
            ("tag", Value::from(self.tag)),
        ])
    }

    /// Plaintext size (`signencrypt.GetPlaintextSize`).
    pub fn plaintext_size(&self) -> u64 {
        plaintext_size(self.size.max(0) as u64)
    }
}

/// `chat1.MessageAttachment` (or the replacement carried by an ATTACHMENTUPLOADED message).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attachment {
    pub object: Asset,
    pub previews: Vec<Asset>,
    pub preview: Option<Asset>,
    pub uploaded: bool,
}

impl Attachment {
    /// From a `MessageAttachment` (or `MessageAttachmentUploaded`) value.
    pub fn from_value(v: &Value) -> Attachment {
        Attachment {
            object: field(v, "object")
                .map(Asset::from_value)
                .unwrap_or_default(),
            previews: field(v, "previews")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(Asset::from_value).collect())
                .unwrap_or_default(),
            preview: field(v, "preview").map(Asset::from_value),
            uploaded: field(v, "uploaded")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    /// The preview to show: the first of `previews`, else `preview` (`AssetFromMessage`).
    pub fn preview_asset(&self) -> Option<&Asset> {
        self.previews
            .first()
            .or(self.preview.as_ref())
            .filter(|a| !a.path.is_empty())
    }

    /// What the UI shows (no keys).
    pub fn meta(&self) -> AttachmentMeta {
        let o = &self.object;
        let preview = self.preview_asset();
        AttachmentMeta {
            filename: o.filename.clone(),
            title: o.title.clone(),
            size: o.plaintext_size(),
            mime_type: o.mime_type.clone(),
            dims: o
                .metadata
                .dims()
                .or_else(|| preview.and_then(|p| p.metadata.dims())),
            preview: preview.map(|p| PreviewMeta {
                mime_type: p.mime_type.clone(),
                dims: p.metadata.dims(),
            }),
            video: matches!(o.metadata, Metadata::Video { .. }),
            ready: !o.path.is_empty(),
        }
    }
}

/// Displayable facts about an attachment, from its verified message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentMeta {
    pub filename: String,
    /// Caption (may be empty; the official client then shows the filename).
    pub title: String,
    /// Plaintext size in bytes.
    pub size: u64,
    pub mime_type: String,
    /// Image or video dimensions.
    pub dims: Option<(i64, i64)>,
    pub preview: Option<PreviewMeta>,
    pub video: bool,
    /// The object has been uploaded (old clients posted a placeholder first).
    pub ready: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewMeta {
    pub mime_type: String,
    pub dims: Option<(i64, i64)>,
}

/// The ATTACHMENT message body (`PostFileAttachment`): uploaded, with the preview both in
/// `preview` and `previews`, no metadata or mentions.
pub fn attachment_body(object: &Asset, preview: Option<&Asset>) -> Value {
    let mut fields = vec![
        ("object", object.to_value()),
        (
            "previews",
            match preview {
                Some(p) => Value::Array(vec![p.to_value()]),
                None => Value::Nil,
            },
        ),
        ("metadata", Value::Nil),
        ("uploaded", Value::from(true)),
        ("userMentions", Value::Nil),
        ("teamMentions", Value::Nil),
        ("emojis", Value::Nil),
    ];
    if let Some(p) = preview {
        fields.push(("preview", p.to_value()));
    }
    msgpack::map([
        ("messageType", Value::from(crate::chat::MT_ATTACHMENT)),
        ("attachment", msgpack::map(fields)),
    ])
}

// ---------------------------------------------------------------------------------------------
// signencrypt streaming (chat/signencrypt/codec.go)

fn packet_len(chunk: u64) -> u64 {
    chunk + (PACKET - CHUNK) as u64
}

/// `signencrypt.GetSealedSize`: full packets, then exactly one short (possibly empty) packet.
pub fn sealed_size(plain: u64) -> u64 {
    let c = CHUNK as u64;
    (plain / c) * packet_len(c) + packet_len(plain % c)
}

/// `signencrypt.GetPlaintextSize`.
pub fn plaintext_size(sealed: u64) -> u64 {
    let p = PACKET as u64;
    let rest = sealed % p;
    (sealed / p) * CHUNK as u64 + rest.saturating_sub((PACKET - CHUNK) as u64)
}

/// Seal one chunk.
fn seal_chunk(
    key: &[u8; 32],
    signer: &SigningKey,
    nonce: &[u8; 16],
    i: u64,
    chunk: &[u8],
) -> Vec<u8> {
    let cn = chunk_nonce(nonce, i);
    let sig = signer.sign(&signencrypt_input(SIGN_PREFIX, key, &cn, chunk));
    let mut signed = Zeroizing::new(Vec::with_capacity(64 + chunk.len()));
    signed.extend_from_slice(&sig);
    signed.extend_from_slice(chunk);
    secretbox_seal(key, &cn, &signed)
}

/// Streaming signencrypt decoder (`NewDecodingReader`): packets of exactly `PACKET` bytes are
/// full chunks; the stream must end with one shorter packet.
struct Decoder {
    key: Zeroizing<[u8; 32]>,
    verify: ed25519_dalek::VerifyingKey,
    nonce: [u8; 16],
    buf: Vec<u8>,
    index: u64,
}

impl Decoder {
    fn new(key: &[u8; 32], verify: &[u8; 32], nonce: [u8; 16]) -> Result<Decoder> {
        Ok(Decoder {
            key: Zeroizing::new(*key),
            verify: ed25519_dalek::VerifyingKey::from_bytes(verify)
                .map_err(|_| att_err("bad verify key"))?,
            nonce,
            buf: Vec::new(),
            index: 0,
        })
    }

    fn open(&self, index: u64, packet: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let cn = chunk_nonce(&self.nonce, index);
        let signed =
            secretbox_open(&self.key, &cn, packet).map_err(|_| att_err("bad chunk (secretbox)"))?;
        if signed.len() < 64 {
            return Err(att_err("short chunk"));
        }
        let (sig, chunk) = signed.split_at(64);
        let sig = ed25519_dalek::Signature::from_bytes(sig.try_into().expect("64 bytes"));
        self.verify
            .verify_strict(&signencrypt_input(SIGN_PREFIX, &self.key, &cn, chunk), &sig)
            .map_err(|_| att_err("bad chunk signature"))?;
        Ok(Zeroizing::new(chunk.to_vec()))
    }

    /// Feed ciphertext; returns the plaintext of the full packets now complete.
    fn write(&mut self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.buf.extend_from_slice(data);
        let mut out = Zeroizing::new(Vec::new());
        let mut used = 0;
        // A packet of exactly PACKET bytes is never the terminal one.
        while self.buf.len() - used >= PACKET {
            let chunk = self.open(self.index, &self.buf[used..used + PACKET])?;
            self.index += 1;
            out.extend_from_slice(&chunk);
            used += PACKET;
        }
        self.buf.drain(..used);
        Ok(out)
    }

    /// The terminal (short) packet: required, so a truncated stream fails.
    fn finish(mut self) -> Result<Zeroizing<Vec<u8>>> {
        let last = std::mem::take(&mut self.buf);
        if last.is_empty() {
            return Err(att_err("truncated (no final chunk)"));
        }
        self.open(self.index, &last)
    }
}

/// Decrypt and verify a whole asset held in memory (previews).
pub fn open_asset(asset: &Asset, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (key, verify, nonce) = asset_keys(asset)?;
    let mut d = Decoder::new(&key, &verify, nonce)?;
    let mut out = d.write(ciphertext)?;
    out.extend_from_slice(&d.finish()?);
    check_hashes(asset, &Sha256::digest(ciphertext), &Sha256::digest(&out))?;
    Ok(out)
}

/// Keys and nonce of an asset; Go refuses assets without key, verify key or hash.
/// Secretbox key, verify key and nonce of an asset.
type AssetKeys = (Zeroizing<[u8; 32]>, [u8; 32], [u8; 16]);

fn asset_keys(a: &Asset) -> Result<AssetKeys> {
    if a.key.is_empty() || a.verify_key.is_empty() || a.enc_hash.is_empty() {
        return Err(att_err("unencrypted attachments are not supported"));
    }
    let key: [u8; 32] = a
        .key
        .as_slice()
        .try_into()
        .map_err(|_| att_err("bad key"))?;
    let verify: [u8; 32] = a
        .verify_key
        .as_slice()
        .try_into()
        .map_err(|_| att_err("bad verify key"))?;
    let nonce = match a.nonce.len() {
        0 => NONCE_CONST,
        16 => a.nonce.as_slice().try_into().expect("16 bytes"),
        _ => return Err(att_err("bad nonce")),
    };
    Ok((Zeroizing::new(key), verify, nonce))
}

fn check_hashes(a: &Asset, enc: &[u8], pt: &[u8]) -> Result<()> {
    use subtle_eq as eq;
    if !eq(&a.enc_hash, enc) {
        return Err(att_err("invalid attachment content hash"));
    }
    if !a.pt_hash.is_empty() && !eq(&a.pt_hash, pt) {
        return Err(att_err("invalid attachment plaintext hash"));
    }
    Ok(())
}

/// Constant-time comparison (as Go's `hmac.Equal`).
fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------------------------------------------------------------------------------------------
// S3 (chat/s3: goamz with signing delegated to the chat server)

/// `chat1.S3Params`, from `getS3Params`: temporary credentials and where new objects go.
#[derive(Clone, Default)]
pub struct S3Params {
    pub bucket: String,
    pub object_key: String,
    pub access_key: String,
    pub acl: String,
    pub region_name: String,
    pub region_endpoint: String,
    pub region_bucket_endpoint: String,
    pub token: String,
}

impl fmt::Debug for S3Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Params")
            .field("bucket", &self.bucket)
            .field("object_key", &self.object_key)
            .field("region_endpoint", &self.region_endpoint)
            .finish_non_exhaustive()
    }
}

/// `chat.1.remote.getS3Params` (temporary credentials, as Go's uploader and downloader ask).
pub async fn get_s3_params(rpc: &Rpc, conv_id: &[u8]) -> Result<S3Params> {
    let arg = msgpack::map([
        ("conversationID", msgpack::bin(conv_id.to_vec())),
        ("tempCreds", Value::from(true)),
    ]);
    let v = rpc
        .call("chat.1.remote.getS3Params", arg, CALL_TIMEOUT)
        .await?;
    Ok(S3Params {
        bucket: string(&v, "bucket"),
        object_key: string(&v, "objectKey"),
        access_key: string(&v, "accessKey"),
        acl: string(&v, "acl"),
        region_name: string(&v, "regionName"),
        region_endpoint: string(&v, "regionEndpoint"),
        region_bucket_endpoint: string(&v, "regionBucketEndpoint"),
        token: string(&v, "token"),
    })
}

/// `chat.1.remote.s3Sign`: the server signs the S3 string-to-sign (version 1, temp creds).
async fn s3_sign(rpc: &Rpc, payload: &str) -> Result<String> {
    let arg = msgpack::map([
        ("version", Value::from(1)),
        ("payload", msgpack::bin(payload.as_bytes().to_vec())),
        ("tempCreds", Value::from(true)),
    ]);
    let v = rpc.call("chat.1.remote.s3Sign", arg, CALL_TIMEOUT).await?;
    let sig = match v {
        Value::Binary(b) => b,
        Value::String(s) => s.into_bytes(),
        _ => return Err(att_err("bad s3Sign reply")),
    };
    String::from_utf8(sig).map_err(|_| att_err("bad s3Sign reply"))
}

/// Endpoints we send S3 credentials to: https on Amazon's S3 domains only. The endpoint of an
/// asset comes from the (verified) sender, so a hostile sender could otherwise make us sign and
/// send requests with our temporary credentials to a host of their choice.
fn check_endpoint(url: &str) -> Result<()> {
    let u = check_url(url)?;
    if !matches!(u.path(), "" | "/") || u.query().is_some() || u.fragment().is_some() {
        return Err(att_err(format!("refusing S3 endpoint {url}")));
    }
    Ok(())
}

/// Parse `url` and require https to an S3 host of AWS, on the default port, without
/// userinfo. Checked on the endpoints and again on every final request URL, before the
/// request (with its credentials) is sent.
fn check_url(url: &str) -> Result<reqwest::Url> {
    let refuse = || att_err(format!("refusing S3 endpoint {url}"));
    let u = reqwest::Url::parse(url).map_err(|_| refuse())?;
    if u.scheme() != "https" {
        return Err(att_err(format!("S3 endpoint is not https: {url}")));
    }
    if !u.username().is_empty() || u.password().is_some() || u.port().is_some_and(|p| p != 443) {
        return Err(refuse());
    }
    let Some(url::Host::Domain(host)) = u.host() else {
        return Err(refuse());
    };
    let host = host.to_ascii_lowercase();
    let ok = host == "s3.amazonaws.com"
        || (host.ends_with(".amazonaws.com")
            && host
                .split('.')
                .any(|l| l == "s3" || l.starts_with("s3-") || l == "s3-accelerate"));
    if ok && !host.split('.').any(str::is_empty) {
        Ok(u)
    } else {
        Err(refuse())
    }
}

/// `Date` header value as Go writes it (`time.RFC1123` in UTC).
fn http_date(t: std::time::SystemTime) -> String {
    let s = t
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (s.div_euclid(86400), s.rem_euclid(86400));
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(m - 1) as usize];
    format!(
        "{weekday}, {d:02} {month} {y:04} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// Path escaping as Go's `(&url.URL{Path: p}).String()` for the characters object keys use.
fn escape_path(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    for b in p.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/!$&'()*+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn escape_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Query parameters that are part of the signature (`s3ParamsToSign`).
const SIGNED_PARAMS: &[&str] = &["partNumber", "uploadId", "uploads"];

/// The AWS v2 string to sign (`S3.sign`): method, Content-MD5, Content-Type, Date, the sorted
/// `x-amz-*` headers, then the bucket path with the signed sub-resources.
fn string_to_sign(
    method: &str,
    headers: &[(&str, String)],
    sign_path: &str,
    query: &[(&str, String)],
) -> String {
    let get = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v.as_str())
    };
    let mut amz: Vec<(String, &str)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
        .filter(|(k, _)| k.starts_with("x-amz-"))
        .collect();
    amz.sort();
    let amz: String = amz.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let mut sub: Vec<(&str, String)> = query
        .iter()
        .filter(|(k, _)| SIGNED_PARAMS.contains(k))
        .map(|(k, v)| {
            let t = if v.is_empty() {
                k.to_string()
            } else {
                format!("{k}={v}")
            };
            (*k, t)
        })
        .collect();
    sub.sort();
    let mut path = sign_path.to_string();
    if !sub.is_empty() {
        path.push('?');
        path.push_str(
            &sub.iter()
                .map(|(_, t)| t.as_str())
                .collect::<Vec<_>>()
                .join("&"),
        );
    }
    format!(
        "{method}\n{}\n{}\n{}\n{amz}{path}",
        get("Content-MD5"),
        get("Content-Type"),
        get("Date")
    )
}

fn http_client() -> Result<reqwest::Client> {
    // S3 has public certificates: Mozilla's roots (compiled in), not the pinned Keybase CA.
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| att_err(format!("TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .tls_backend_preconfigured(tls)
        .connect_timeout(S3_CONNECT_TIMEOUT)
        .read_timeout(S3_IDLE_TIMEOUT)
        .build()
        .map_err(|e| att_err(format!("http client: {e}")))
}

fn http_err(what: &str, e: reqwest::Error) -> Error {
    Error::Http {
        endpoint: format!("s3 {what}"),
        source: e,
    }
}

/// A bucket at an endpoint, with the temporary credentials of `getS3Params`.
struct Bucket<'a> {
    rpc: &'a Rpc,
    http: reqwest::Client,
    access_key: String,
    token: String,
    endpoint: String,
    bucket_endpoint: String,
    bucket: String,
}

impl<'a> Bucket<'a> {
    /// Where new objects go (`regionFromParams`).
    fn for_upload(rpc: &'a Rpc, p: &S3Params) -> Result<Bucket<'a>> {
        check_endpoint(&p.region_endpoint)?;
        if !p.region_bucket_endpoint.is_empty() {
            check_endpoint(&p.region_bucket_endpoint.replace("${bucket}", "s3"))?;
        }
        let bucket = if p.region_bucket_endpoint.is_empty() {
            p.bucket.clone()
        } else {
            p.bucket.to_lowercase()
        };
        Ok(Bucket {
            rpc,
            http: http_client()?,
            access_key: p.access_key.clone(),
            token: p.token.clone(),
            endpoint: p.region_endpoint.clone(),
            bucket_endpoint: p.region_bucket_endpoint.clone(),
            bucket,
        })
    }

    /// Where an asset is (`regionFromAsset`: its endpoint, path-style).
    fn for_asset(rpc: &'a Rpc, p: &S3Params, a: &Asset) -> Result<Bucket<'a>> {
        check_endpoint(&a.endpoint)?;
        Ok(Bucket {
            rpc,
            http: http_client()?,
            access_key: p.access_key.clone(),
            token: p.token.clone(),
            endpoint: a.endpoint.clone(),
            bucket_endpoint: String::new(),
            bucket: a.bucket.clone(),
        })
    }

    /// Sign and send one request (`S3.prepare` + `S3.run`); non-2xx is an error.
    async fn request(
        &self,
        method: reqwest::Method,
        key: &str,
        query: &[(&str, String)],
        mut headers: Vec<(&str, String)>,
        body: Option<Vec<u8>>,
        timeout: Option<Duration>,
    ) -> Result<reqwest::Response> {
        if self.bucket.is_empty() || self.bucket.contains(['/', ':', '@']) {
            return Err(att_err(format!("bad S3 bucket {:?}", self.bucket)));
        }
        let path = if key.starts_with('/') {
            key.to_string()
        } else {
            format!("/{key}")
        };
        let (base, url_path) = if self.bucket_endpoint.is_empty() {
            (self.endpoint.clone(), format!("/{}{path}", self.bucket))
        } else {
            (
                self.bucket_endpoint.replace("${bucket}", &self.bucket),
                path.clone(),
            )
        };
        let sign_path = escape_path(&format!("/{}{path}", self.bucket));
        if !self.token.is_empty() {
            headers.push(("x-amz-security-token", self.token.clone()));
        }
        headers.push(("Date", http_date(std::time::SystemTime::now())));
        let payload = string_to_sign(method.as_str(), &headers, &sign_path, query);
        let sig = s3_sign(self.rpc, &payload).await?;
        headers.push(("Authorization", format!("AWS {}:{sig}", self.access_key)));
        let mut url = format!("{}{}", base.trim_end_matches('/'), escape_path(&url_path));
        if !query.is_empty() {
            let mut q: Vec<_> = query.to_vec();
            q.sort();
            url.push('?');
            url.push_str(
                &q.iter()
                    .map(|(k, v)| format!("{}={}", escape_query(k), escape_query(v)))
                    .collect::<Vec<_>>()
                    .join("&"),
            );
        }
        let url = check_url(&url)?;
        let mut req = self.http.request(method.clone(), url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        if let Some(b) = body {
            req = req.body(b);
        }
        // Never the key: logs show this name.
        let what = method.to_string();
        let resp = req.send().await.map_err(|e| http_err(&what, e))?;
        let status = resp.status();
        if !matches!(status.as_u16(), 200 | 204 | 206) {
            let text = resp.text().await.unwrap_or_default();
            let code = xml_tag(&text, "Code").unwrap_or_default();
            let msg = xml_tag(&text, "Message").unwrap_or_default();
            return Err(att_err(format!("S3 {what}: {status} {code} {msg}")));
        }
        Ok(resp)
    }

    /// `request` retried on transport errors (Go's attempt strategy).
    async fn request_retry(
        &self,
        method: reqwest::Method,
        key: &str,
        query: &[(&str, String)],
        headers: Vec<(&str, String)>,
        body: Option<Vec<u8>>,
        timeout: Option<Duration>,
    ) -> Result<reqwest::Response> {
        let mut last = None;
        for attempt in 0..S3_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(500 * attempt as u64)).await;
            }
            match self
                .request(
                    method.clone(),
                    key,
                    query,
                    headers.clone(),
                    body.clone(),
                    timeout,
                )
                .await
            {
                Err(e @ Error::Http { .. }) => last = Some(e),
                r => return r,
            }
        }
        Err(last.expect("at least one attempt"))
    }
}

/// The text of the first `<tag>` element (S3's small XML replies).
fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    Some(xml[start..end].to_string())
}

// ---------------------------------------------------------------------------------------------
// Upload (S3Store.UploadAsset, PutS3, putSingle, putMultiPipeline)

/// Progress of a transfer: bytes done (ciphertext) and total.
pub type Progress<'a> = &'a (dyn Fn(u64, u64) + Send + Sync);

/// Encrypts a plaintext stream chunk by chunk (`NewEncodingReader`).
struct Encoder<R> {
    src: R,
    remaining: u64,
    key: Zeroizing<[u8; 32]>,
    signer: SigningKey,
    nonce: [u8; 16],
    index: u64,
    done: bool,
    pt_hash: Sha256,
}

impl<R: AsyncRead + Unpin> Encoder<R> {
    /// The next packet, `None` after the terminal one. The source must hold exactly the size
    /// given (a file that changes while uploading fails).
    async fn next(&mut self) -> Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        let n = self.remaining.min(CHUNK as u64) as usize;
        let mut chunk = Zeroizing::new(vec![0; n]);
        self.src.read_exact(&mut chunk).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                att_err("the file shrank while uploading")
            } else {
                Error::Io(e)
            }
        })?;
        self.remaining -= n as u64;
        if n < CHUNK {
            self.done = true;
            let mut probe = [0u8; 1];
            if self.src.read(&mut probe).await? != 0 {
                return Err(att_err("the file grew while uploading"));
            }
        }
        self.pt_hash.update(&chunk[..]);
        let p = seal_chunk(&self.key, &self.signer, &self.nonce, self.index, &chunk);
        self.index += 1;
        Ok(Some(p))
    }
}

/// What to upload: a source of exactly `size` bytes.
pub struct Source {
    pub reader: Box<dyn AsyncRead + Unpin + Send>,
    pub size: u64,
}

impl Source {
    pub fn bytes(b: Vec<u8>) -> Source {
        Source {
            size: b.len() as u64,
            reader: Box::new(std::io::Cursor::new(b)),
        }
    }
}

/// The nonce of an upload task (`UploadTask.Nonce`): SHA-256 of `"<outbox hex>:<preview>"`.
pub fn task_nonce(outbox_id: &[u8], preview: bool) -> [u8; 16] {
    let h = Sha256::digest(format!("{}:{preview}", hex::encode(outbox_id)).as_bytes());
    h[..16].try_into().expect("16 bytes")
}

/// Encrypt `src` under fresh keys and put it at `params.object_key` (`UploadAsset`). The
/// returned asset carries keys, nonce and both hashes; title, MIME type and metadata are the
/// caller's.
pub async fn upload_asset(
    rpc: &Rpc,
    params: &S3Params,
    filename: &str,
    src: Source,
    nonce: [u8; 16],
    progress: Progress<'_>,
) -> Result<Asset> {
    let size = sealed_size(src.size);
    if size > MAX_PARTS * BLOCK as u64 {
        return Err(att_err("file too large"));
    }
    let bucket = Bucket::for_upload(rpc, params)?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(random_bytes());
    let signer = SigningKey::from_seed(&seed);
    let mut enc = Encoder {
        src: src.reader,
        remaining: src.size,
        key: Zeroizing::new(random_bytes()),
        signer,
        nonce,
        index: 0,
        done: false,
        pt_hash: Sha256::new(),
    };
    let mut enc_hash = Sha256::new();
    let key = &params.object_key;
    let mut sent = 0u64;
    progress(0, size);
    if size <= MIN_MULTI {
        let mut body = Vec::with_capacity(size as usize);
        while let Some(p) = enc.next().await? {
            body.extend_from_slice(&p);
        }
        enc_hash.update(&body);
        let headers = vec![
            ("Content-Type", "application/octet-stream".to_string()),
            ("x-amz-acl", params.acl.clone()),
        ];
        bucket
            .request_retry(
                reqwest::Method::PUT,
                key,
                &[],
                headers,
                Some(body),
                Some(S3_REQUEST_TIMEOUT),
            )
            .await?;
        progress(size, size);
    } else {
        multipart(
            &bucket,
            params,
            &mut enc,
            &mut enc_hash,
            size,
            &mut sent,
            progress,
        )
        .await?;
    }
    Ok(Asset {
        filename: Path::new(filename)
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default(),
        region: params.region_name.clone(),
        endpoint: params.region_endpoint.clone(),
        bucket: params.bucket.clone(),
        path: key.clone(),
        size: size as i64,
        key: enc.key.to_vec(),
        verify_key: enc.signer.public().to_vec(),
        enc_hash: enc_hash.finalize().to_vec(),
        pt_hash: enc.pt_hash.clone().finalize().to_vec(),
        nonce: nonce.to_vec(),
        ..Default::default()
    })
}

/// `putMultiPipeline`: 5 MiB parts of the ciphertext stream, a few in flight at once.
async fn multipart<R: AsyncRead + Unpin>(
    bucket: &Bucket<'_>,
    params: &S3Params,
    enc: &mut Encoder<R>,
    enc_hash: &mut Sha256,
    size: u64,
    sent: &mut u64,
    progress: Progress<'_>,
) -> Result<()> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    let key = &params.object_key;
    let init = bucket
        .request_retry(
            reqwest::Method::POST,
            key,
            &[("uploads", String::new())],
            vec![
                ("Content-Type", "application/octet-stream".to_string()),
                ("x-amz-acl", params.acl.clone()),
            ],
            Some(Vec::new()),
            Some(Duration::from_secs(60)),
        )
        .await?;
    let text = init
        .text()
        .await
        .map_err(|e| http_err("init multipart", e))?;
    let upload_id = xml_tag(&text, "UploadId").ok_or_else(|| att_err("no UploadId"))?;
    let put_part = |n: u64, block: Vec<u8>| {
        let upload_id = upload_id.clone();
        async move {
            use base64::Engine;
            use md5::Digest as _;
            let md5 = md5::Md5::digest(&block);
            let len = block.len() as u64;
            let headers = vec![(
                "Content-MD5",
                base64::engine::general_purpose::STANDARD.encode(md5),
            )];
            let query = [("partNumber", n.to_string()), ("uploadId", upload_id)];
            let resp = bucket
                .request_retry(
                    reqwest::Method::PUT,
                    key,
                    &query,
                    headers,
                    Some(block),
                    Some(S3_REQUEST_TIMEOUT),
                )
                .await?;
            let etag = resp
                .headers()
                .get("ETag")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .ok_or_else(|| att_err("part upload succeeded with no ETag"))?;
            if etag.trim_matches('"') != hex::encode(md5) {
                return Err(att_err(format!("part {n}: ETag mismatch")));
            }
            Ok::<_, Error>((n, etag, len))
        }
    };
    let mut parts: Vec<(u64, String)> = Vec::new();
    let mut inflight = FuturesUnordered::new();
    let mut pending: Vec<u8> = Vec::with_capacity(BLOCK + PACKET);
    let mut n = 0u64;
    let mut eof = false;
    loop {
        // Keep the pipeline full: blocks of exactly BLOCK bytes, the last one shorter.
        while inflight.len() < PARALLEL_PARTS {
            while !eof && pending.len() < BLOCK {
                match enc.next().await? {
                    Some(p) => pending.extend_from_slice(&p),
                    None => eof = true,
                }
            }
            if pending.is_empty() {
                break;
            }
            let rest = if pending.len() > BLOCK {
                pending.split_off(BLOCK)
            } else {
                Vec::new()
            };
            let block = std::mem::replace(&mut pending, rest);
            enc_hash.update(&block);
            n += 1;
            inflight.push(put_part(n, block));
        }
        match inflight.next().await {
            Some(r) => {
                let (n, etag, len) = r?;
                parts.push((n, etag));
                *sent += len;
                progress(*sent, size);
            }
            None => break,
        }
    }
    parts.sort();
    let xml: String = parts
        .iter()
        .map(|(n, etag)| {
            format!(
                "<Part><PartNumber>{n}</PartNumber><ETag>{}</ETag></Part>",
                etag.replace('"', "&#34;")
            )
        })
        .collect();
    let xml = format!("<CompleteMultipartUpload>{xml}</CompleteMultipartUpload>");
    let resp = bucket
        .request_retry(
            reqwest::Method::POST,
            key,
            &[("uploadId", upload_id.clone())],
            vec![],
            Some(xml.into_bytes()),
            Some(Duration::from_secs(300)),
        )
        .await?;
    let text = resp
        .text()
        .await
        .map_err(|e| http_err("complete multipart", e))?;
    if text.contains("<Error>") {
        return Err(att_err(format!(
            "S3 complete: {} {}",
            xml_tag(&text, "Code").unwrap_or_default(),
            xml_tag(&text, "Message").unwrap_or_default()
        )));
    }
    progress(size, size);
    Ok(())
}

/// Upload a file and its preview (`Uploader.upload`): preprocess it, get S3 params, then put the
/// object and the preview (at the object key plus "50", hex for "P") concurrently. Returns the
/// ATTACHMENT message body to post. `progress` covers both.
pub async fn upload_file(
    rpc: &Rpc,
    conv_id: &[u8],
    outbox_id: &[u8],
    path: &Path,
    title: &str,
    progress: Progress<'_>,
) -> Result<Value> {
    let upload = upload_slot().await?;
    upload_file_in_slot(rpc, conv_id, outbox_id, path, title, progress, &upload, None).await
}

/// Use the slot the client acquired before its conversation/permission checks. Keeping
/// the same slot through posting bounds the full operation without acquiring it twice.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_file_in_slot(
    rpc: &Rpc,
    conv_id: &[u8],
    outbox_id: &[u8],
    path: &Path,
    title: &str,
    progress: Progress<'_>,
    upload: &UploadSlot,
    expected: Option<FileVersion>,
) -> Result<Value> {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    let filename = path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .ok_or_else(|| att_err("not a file"))?;
    let file = tokio::fs::File::open(path).await?.into_std().await;
    if let Some(expected) = expected { expected.check(&file.metadata()?)?; }
    let (pre, file, size) = {
        let filename = filename.clone();
        let upload = upload.clone();
        // A cancelled async caller cannot stop this worker. Keep its copy of the slot
        // until it returns; the caller holds its own copy through the rest of the send.
        tokio::task::spawn_blocking(move || {
            let _upload = upload;
            preprocess_open(file, &filename)
        })
        .await
        .map_err(att_err)??
    };
    if let Some(expected) = expected { expected.check(&file.metadata()?)?; }
    let file = tokio::fs::File::from_std(file);
    let checker = if expected.is_some() { Some(file.try_clone().await?) } else { None };
    let params = get_s3_params(rpc, conv_id).await?;
    let main_total = sealed_size(size);
    let prev_total = pre
        .preview
        .as_ref()
        .map_or(0, |p| sealed_size(p.data.len() as u64));
    let (main_done, prev_done) = (AtomicU64::new(0), AtomicU64::new(0));
    let report = || {
        progress(
            main_done.load(SeqCst) + prev_done.load(SeqCst),
            main_total + prev_total,
        )
    };
    let main_progress = |d, _| {
        main_done.store(d, SeqCst);
        report()
    };
    let prev_progress = |d, _| {
        prev_done.store(d, SeqCst);
        report()
    };
    let main = upload_asset(
        rpc,
        &params,
        &filename,
        Source {
            reader: Box::new(file),
            size,
        },
        task_nonce(outbox_id, false),
        &main_progress,
    );
    let preview = async {
        let Some(p) = &pre.preview else {
            return Ok(None);
        };
        let mut pp = params.clone();
        pp.object_key.push_str("50");
        let mut asset = upload_asset(
            rpc,
            &pp,
            &filename,
            Source::bytes(p.data.clone()),
            task_nonce(outbox_id, true),
            &prev_progress,
        )
        .await?;
        asset.mime_type = p.mime_type.clone();
        asset.metadata = p.metadata.clone();
        asset.tag = 0;
        Ok::<Option<Asset>, Error>(Some(asset))
    };
    let (mut object, preview) = tokio::try_join!(main, preview)?;
    if let (Some(expected), Some(checker)) = (expected, checker) {
        // The source is no longer read after this check. Never announce an asset
        // assembled from a file changed in place during preprocessing/upload.
        expected.check(&checker.metadata().await?)?;
    }
    object.title = title.to_string();
    object.mime_type = pre.mime_type.clone();
    object.metadata = pre.metadata.clone();
    Ok(attachment_body(&object, preview.as_ref()))
}

// ---------------------------------------------------------------------------------------------
// Download (S3Store.DownloadAsset / DecryptAsset)

/// Where a download goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveMode {
    /// Replace the file at the path (the user chose it, e.g. in a save dialog). An existing
    /// file is kept until the download has fully succeeded.
    Replace,
    /// Replacement consent applies only to this observed destination entry.
    ReplaceConfirmed(FileVersion),
    /// Never overwrite: use the path, or `name (n).ext` next to it, reserved atomically.
    Unique,
    /// Exactly this path, which must not exist yet (reserved atomically; fails with
    /// `AlreadyExists` otherwise).
    New,
}

/// A file version observed by a chooser or an opened attachment source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileVersion {
    len: u64,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64, i64, i64),
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

impl FileVersion {
    pub fn size(self) -> u64 { self.len }

    pub fn check(self, metadata: &std::fs::Metadata) -> Result<()> {
        if self == Self::from_metadata(metadata) && metadata.is_file() { Ok(()) }
        else { Err(att_err("The file changed on disk. Attach it again to review the new file before sending.")) }
    }
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: metadata.len(),
            #[cfg(unix)]
            identity: (metadata.dev(), metadata.ino(), metadata.mtime(), metadata.mtime_nsec(), metadata.ctime(), metadata.ctime_nsec()),
            #[cfg(not(unix))]
            modified: metadata.modified().ok(),
        }
    }

    fn at(path: &Path) -> std::io::Result<Self> {
        std::fs::symlink_metadata(path).map(|metadata| Self::from_metadata(&metadata))
    }
}

impl SaveMode {
    /// Capture the destination when the user chooses or confirms it.
    pub fn for_destination(path: &Path) -> std::io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() || metadata.file_type().is_symlink() => {
                Ok(Self::ReplaceConfirmed(FileVersion::from_metadata(&metadata)))
            }
            Ok(_) => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::New),
            Err(error) => Err(error),
        }
    }
}

/// A file this download created. Removed on drop unless kept, and only if it is still the
/// file we created (same inode on unix).
struct Owned {
    path: PathBuf,
    #[cfg(unix)]
    id: (u64, u64),
    keep: bool,
}

impl Owned {
    async fn create(path: PathBuf) -> std::io::Result<(Owned, tokio::fs::File)> {
        // A canceled async open can still create the file on a blocking worker.
        // Construct its cleanup guard on that same worker before returning anything:
        // if the caller disappears, dropping the detached result removes our file.
        let (owned, file) = tokio::task::spawn_blocking(move || {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let file = opts.open(&path)?;
            #[cfg(unix)]
            let id = {
                use std::os::unix::fs::MetadataExt;
                let metadata = file.metadata()?;
                (metadata.dev(), metadata.ino())
            };
            Ok::<_, std::io::Error>((Owned { path, #[cfg(unix)] id, keep: false }, file))
        }).await.map_err(std::io::Error::other)??;
        Ok((owned, tokio::fs::File::from_std(file)))
    }

    fn ours(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.id)
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.keep && self.ours() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn filename_prefix(text: &str, max_bytes: usize) -> &str {
    let mut end = text.len().min(max_bytes);
    while !text.is_char_boundary(end) { end -= 1; }
    &text[..end]
}

/// `stem (n).ext` for `n > 0`, within the usual 255-byte filename component limit.
fn numbered(name: &str, n: u32) -> String {
    if n == 0 {
        return name.to_string();
    }
    let p = Path::new(name);
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let suffix = format!(" ({n})");
    let available = 255_usize.saturating_sub(suffix.len());
    match p.extension() {
        Some(e) => {
            let extension = e.to_string_lossy();
            // Preserve ordinary extensions. An unusually long one must leave room
            // for the original stem's first character as well as the distinct suffix.
            let first = stem.chars().next().map_or(0, char::len_utf8);
            let extension = filename_prefix(&extension, available.saturating_sub(1 + first));
            let stem = filename_prefix(&stem, available.saturating_sub(1 + extension.len()));
            format!("{stem}{suffix}.{extension}")
        }
        None => format!("{}{suffix}", filename_prefix(&stem, available)),
    }
}

/// The output of a download, written with mode 0600. Dropped without `commit` (failure,
/// cancellation), it removes only the file it created (if that is still the file there).
///
/// - `Replace`: plaintext goes to an owned temporary sibling, renamed over the destination by
///   `commit` once the download is verified; an existing file is untouched until then.
/// - `New` and `Unique`: plaintext also goes to a private temporary sibling. Commit
///   publishes it atomically without replacing anything at the final name. Numbered
///   destinations are chosen at commit, so concurrent downloads remain distinct.
pub struct OutputFile {
    out: Owned,
    /// `Replace`: where `out` (a temporary) is moved by `commit`.
    rename_to: Option<(PathBuf, FileVersion)>,
    create_to: Option<(PathBuf, bool)>,
    file: Option<tokio::fs::File>,
}

impl OutputFile {
    pub async fn create(dest: &Path, mode: SaveMode) -> Result<OutputFile> {
        // Callers without an earlier chooser snapshot still bind replacement to
        // the entry present now; absent destinations are reserved exclusively.
        let mode = if mode == SaveMode::Replace { SaveMode::for_destination(dest)? } else { mode };
        let name = dest
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| att_err("the destination has no file name"))?;
        let dir = match dest.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let rename_to = match mode {
            SaveMode::Replace | SaveMode::ReplaceConfirmed(_) => {
                let current = FileVersion::at(dest)?;
                if matches!(mode, SaveMode::ReplaceConfirmed(expected) if expected != current) {
                    return Err(att_err("the destination changed; choose Save As again"));
                }
                Some((dest.to_path_buf(), current))
            }
            SaveMode::New => {
                if std::fs::symlink_metadata(dest).is_ok() {
                    return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
                }
                None
            }
            SaveMode::Unique => None,
        };
        let create_to = rename_to.is_none().then(|| (dir.join(&name), mode == SaveMode::Unique));
        let tag = hex::encode(crate::crypto::random_bytes::<6>());
        let (out, file) = Owned::create(dir.join(format!(".rustkeybase-{tag}.part"))).await?;
        Ok(OutputFile {
            out,
            rename_to,
            create_to,
            file: Some(file),
        })
    }

    /// Where the plaintext is written.
    pub fn file(&mut self) -> &mut tokio::fs::File {
        self.file.as_mut().expect("not committed")
    }

    /// Flush and keep the verified file (moving it into place for `Replace`); returns its path.
    pub async fn commit(mut self) -> Result<PathBuf> {
        if let Some(f) = self.file.take() {
            f.sync_all().await?;
        }
        if !self.out.ours() {
            return Err(att_err("the file was replaced during the download"));
        }
        match self.rename_to.take() {
            Some((target, expected)) => self.replace(target, expected).await,
            None => {
                let (target, unique) = self.create_to.take().expect("new output destination");
                self.publish_new(target, unique).await
            }
        }
    }

    async fn publish_new(mut self, target: PathBuf, unique: bool) -> Result<PathBuf> {
        let path = self.out.path.clone();
        #[cfg(unix)]
        let identity = self.out.id;
        // Keep cleanup ownership in this future. If canceled before the queued
        // worker starts, the temporary disappears and cannot be published later.
        let result = tokio::task::spawn_blocking(move || {
            let ours = std::fs::symlink_metadata(&path).is_ok_and(|metadata| {
                #[cfg(unix)] {
                    use std::os::unix::fs::MetadataExt;
                    (metadata.dev(), metadata.ino()) == identity
                }
                #[cfg(not(unix))] { let _ = metadata; true }
            });
            if !ours { return Err(att_err("the temporary download was replaced")); }
            let name = target.file_name().unwrap().to_string_lossy();
            for n in 0..=10_000 {
                let destination = if n == 0 { target.clone() } else { target.with_file_name(numbered(&name, n)) };
                match publish_without_replacement(&path, &destination) {
                    Ok(()) => return Ok(destination),
                    Err(e) if unique && e.kind() == std::io::ErrorKind::AlreadyExists && n < 10_000 => {},
                    Err(e) => return Err(e.into()),
                }
            }
            unreachable!("bounded numbered output loop")
        }).await.map_err(att_err)?;
        if result.is_ok() {
            // Linux rename has removed the temporary. Other platforms may use a
            // hard link; remove only that temporary name, leaving the published file.
            if self.out.ours() { let _ = std::fs::remove_file(&self.out.path); }
            self.out.keep = true;
        }
        result
    }

    async fn replace(mut self, target: PathBuf, expected: FileVersion) -> Result<PathBuf> {
        let path = self.out.path.clone();
        #[cfg(unix)]
        let identity = self.out.id;
        // Keep Owned in the async future: cancellation while this worker is queued
        // removes the temporary before the worker can publish it.
        let result = tokio::task::spawn_blocking(move || {
            let ours = std::fs::symlink_metadata(&path).is_ok_and(|metadata| {
                #[cfg(unix)] {
                    use std::os::unix::fs::MetadataExt;
                    (metadata.dev(), metadata.ino()) == identity
                }
                #[cfg(not(unix))] { let _ = metadata; true }
            });
            // No portable atomic compare-and-rename exists. Keep the entry check
            // and rename in one worker without an asynchronous handoff between.
            if !ours || FileVersion::at(&target).ok() != Some(expected) {
                return Err(att_err("the destination changed; choose Save As again"));
            }
            std::fs::rename(&path, &target)?;
            Ok(target)
        }).await.map_err(att_err)?;
        if result.is_ok() { self.out.keep = true; }
        result
    }
}

/// Atomic publication of a completed temporary, never replacing an existing entry.
#[cfg(target_os = "linux")]
fn publish_without_replacement(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(from.as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are owned NUL-terminated strings for this call. No
    // descriptors or pointers are retained by renameat2.
    let result = unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE) };
    if result == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(not(target_os = "linux"))]
fn publish_without_replacement(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::hard_link(from, to)
}

/// Delete `assets` of conversation `conv_id` from S3 after their messages were deleted (Go's
/// `deleteAssets`). Best effort, like Go: every asset is tried; the first error is returned.
pub async fn delete_assets(rpc: &Rpc, conv_id: &[u8], assets: &[Asset]) -> Result<()> {
    if assets.is_empty() {
        return Ok(());
    }
    let params = get_s3_params(rpc, conv_id).await?;
    let mut first = None;
    for a in assets.iter().filter(|a| !a.path.is_empty()) {
        let r = match Bucket::for_asset(rpc, &params, a) {
            Ok(b) => b
                .request_retry(reqwest::Method::DELETE, &a.path, &[], vec![], None, None)
                .await
                .map(drop),
            Err(e) => Err(e),
        };
        if let Err(e) = r {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

/// Fetch `asset` (of conversation `conv_id`), verify and decrypt it into `out`. On error the
/// sink may hold a verified prefix of the plaintext: callers must discard it. Returns the
/// plaintext size.
pub async fn download_asset(
    rpc: &Rpc,
    conv_id: &[u8],
    asset: &Asset,
    out: &mut (dyn AsyncWrite + Unpin + Send),
    progress: Progress<'_>,
) -> Result<u64> {
    let (key, verify, nonce) = asset_keys(asset)?;
    if asset.path.is_empty() {
        return Err(att_err("the attachment has not been uploaded"));
    }
    let params = get_s3_params(rpc, conv_id).await?;
    let bucket = Bucket::for_asset(rpc, &params, asset)?;
    let mut resp = bucket
        .request_retry(reqwest::Method::GET, &asset.path, &[], vec![], None, None)
        .await?;
    let total = asset.size.max(0) as u64;
    let mut dec = Decoder::new(&key, &verify, nonce)?;
    let (mut enc_hash, mut pt_hash) = (Sha256::new(), Sha256::new());
    let (mut got, mut written) = (0u64, 0u64);
    progress(0, total);
    while let Some(chunk) = resp.chunk().await.map_err(|e| http_err("download", e))? {
        got += chunk.len() as u64;
        if got > total {
            return Err(att_err("more data than the attachment's size"));
        }
        enc_hash.update(&chunk);
        let plain = dec.write(&chunk)?;
        pt_hash.update(&plain[..]);
        out.write_all(&plain).await?;
        written += plain.len() as u64;
        progress(got, total);
    }
    let last = dec.finish()?;
    pt_hash.update(&last[..]);
    out.write_all(&last).await?;
    written += last.len() as u64;
    check_hashes(asset, &enc_hash.finalize(), &pt_hash.finalize())?;
    out.flush().await?;
    Ok(written)
}

/// A preview asset, verified and decrypted into memory (size-capped).
pub async fn fetch_preview(rpc: &Rpc, conv_id: &[u8], asset: &Asset) -> Result<Zeroizing<Vec<u8>>> {
    if asset.size > MAX_PREVIEW_BYTES {
        return Err(att_err("preview too large"));
    }
    let mut buf = Vec::new();
    download_asset(rpc, conv_id, asset, &mut buf, &|_, _| {}).await?;
    Ok(Zeroizing::new(buf))
}

// ---------------------------------------------------------------------------------------------
// Preprocessing: MIME type and preview (preprocess.go, preview.go)

/// A preview image to upload with an attachment.
#[derive(Clone, Debug)]
pub struct Preview {
    pub data: Vec<u8>,
    pub mime_type: String,
    pub metadata: Metadata,
}

/// What we learned about a file before uploading it (`Preprocess`).
#[derive(Clone, Debug, Default)]
pub struct Prepared {
    pub mime_type: String,
    /// Metadata of the object itself (image or video dimensions).
    pub metadata: Metadata,
    pub preview: Option<Preview>,
}

/// Content type like Go's `DetectMIMEType` (`http.DetectContentType` on the first 512 bytes,
/// then the extension map when that says `application/octet-stream`).
pub fn detect_mime(head: &[u8], filename: &str) -> String {
    let head = &head[..head.len().min(512)];
    let starts = |p: &[u8]| head.starts_with(p);
    let sniffed = if starts(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if starts(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if starts(b"GIF87a") || starts(b"GIF89a") {
        "image/gif"
    } else if head.len() >= 14 && &head[..4] == b"RIFF" && &head[8..14] == b"WEBPVP" {
        "image/webp"
    } else if starts(b"BM") {
        "image/bmp"
    } else if starts(b"\x00\x00\x01\x00") || starts(b"\x00\x00\x02\x00") {
        "image/x-icon"
    } else if starts(b"%PDF-") {
        "application/pdf"
    } else if starts(b"PK\x03\x04") {
        "application/zip"
    } else if starts(b"\x1f\x8b\x08") {
        "application/x-gzip"
    } else if starts(b"Rar!\x1a\x07") {
        "application/x-rar-compressed"
    } else if starts(b"OggS\x00") {
        "application/ogg"
    } else if starts(b"ID3") {
        "audio/mpeg"
    } else if starts(b"\x1a\x45\xdf\xa3") {
        "video/webm"
    } else if head.len() >= 12 && &head[4..8] == b"ftyp" && !head[8..12].starts_with(b"qt") {
        "video/mp4"
    } else if starts(b"\xef\xbb\xbf") || (!head.is_empty() && !head.iter().any(|&b| is_binary(b))) {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    if sniffed == "application/octet-stream" {
        let ext = Path::new(filename)
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
            .unwrap_or_default();
        if let Some((_, t)) = MIME_TYPES.iter().find(|(e, _)| *e == ext) {
            return t.to_string();
        }
    }
    sniffed.to_string()
}

/// The control bytes `http.DetectContentType` treats as binary.
fn is_binary(b: u8) -> bool {
    matches!(b, 0x00..=0x08 | 0x0b | 0x0e..=0x1a | 0x1c..=0x1f)
}

/// Part of Go's extension map (`mime_types.go`).
const MIME_TYPES: &[(&str, &str)] = &[
    (".3gp", "video/3gpp"),
    (".7z", "application/x-7z-compressed"),
    (".aac", "audio/aac"),
    (".avi", "video/x-msvideo"),
    (".bmp", "image/x-ms-bmp"),
    (".css", "text/css"),
    (".doc", "application/msword"),
    (
        ".docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    (".flv", "video/x-flv"),
    (".gif", "image/gif"),
    (".heic", "image/heif"),
    (".heif", "image/heif"),
    (".htm", "text/html"),
    (".html", "text/html"),
    (".ico", "image/x-icon"),
    (".jpeg", "image/jpeg"),
    (".jpg", "image/jpeg"),
    (".js", "application/javascript"),
    (".json", "application/json"),
    (".m4a", "audio/x-m4a"),
    (".m4v", "video/x-m4v"),
    (".mkv", "video/x-matroska"),
    (".mov", "video/quicktime"),
    (".mp3", "audio/mpeg"),
    (".mp4", "video/mp4"),
    (".mpeg", "video/mpeg"),
    (".mpg", "video/mpeg"),
    (".odt", "application/vnd.oasis.opendocument.text"),
    (".ods", "application/vnd.oasis.opendocument.spreadsheet"),
    (".ogg", "audio/ogg"),
    (".pdf", "application/pdf"),
    (".png", "image/png"),
    (".ppt", "application/vnd.ms-powerpoint"),
    (
        ".pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ),
    (".rar", "application/x-rar-compressed"),
    (".rtf", "application/rtf"),
    (".svg", "image/svg+xml"),
    (".tif", "image/tiff"),
    (".tiff", "image/tiff"),
    (".txt", "text/plain"),
    (".webm", "video/webm"),
    (".webp", "image/webp"),
    (".wmv", "video/x-ms-wmv"),
    (".xls", "application/vnd.ms-excel"),
    (
        ".xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
    (".xml", "text/xml"),
    (".zip", "application/zip"),
];

/// `previewDimensions`: fit into 640x640 keeping the aspect ratio; never upscale.
fn preview_dims(w: u32, h: u32) -> (u32, u32) {
    if w <= PREVIEW_SIZE && h <= PREVIEW_SIZE {
        return (w, h);
    }
    let (mut nw, mut nh) = (w as u64, h as u64);
    if nw > PREVIEW_SIZE as u64 {
        nh = (nh * PREVIEW_SIZE as u64 / nw).max(1);
        nw = PREVIEW_SIZE as u64;
    }
    if nh > PREVIEW_SIZE as u64 {
        nw = (nw * PREVIEW_SIZE as u64 / nh).max(1);
        nh = PREVIEW_SIZE as u64;
    }
    (nw as u32, nh as u32)
}

fn limits(budget: u64) -> image::Limits {
    let mut l = image::Limits::default();
    l.max_image_width = Some(MAX_IMAGE_SIDE);
    l.max_image_height = Some(MAX_IMAGE_SIDE);
    l.max_alloc = Some(budget);
    l
}

/// Decode a still image (the first frame of a GIF), applying the EXIF orientation as Go's
/// camlistore decoder does.
/// At most `budget` bytes are allocated for pixels.
/// The only image formats decoded (previews, display, uploads).
const DECODABLE: [image::ImageFormat; 4] = [
    image::ImageFormat::Png,
    image::ImageFormat::Jpeg,
    image::ImageFormat::Gif,
    image::ImageFormat::WebP,
];

fn decode(data: &[u8], budget: u64) -> Result<image::DynamicImage> {
    use image::ImageDecoder;
    let mut r = image::ImageReader::new(std::io::Cursor::new(data))
        .with_guessed_format()
        .map_err(|e| att_err(format!("image: {e}")))?;
    // Only these decoders are compiled in, but check explicitly anyway: untrusted
    // attachment bytes must never reach any other decoder (a feature added elsewhere in
    // the dependency tree would otherwise enable it silently).
    match r.format() {
        Some(f) if DECODABLE.contains(&f) => {}
        Some(f) => return Err(att_err(format!("image: unsupported format {f:?}"))),
        None => return Err(att_err("image: unknown format")),
    }
    r.limits(limits(budget));
    let mut dec = r
        .into_decoder()
        .map_err(|e| att_err(format!("image: {e}")))?;
    // The decoder's own buffer plus one 8-bit RGBA copy (previews and display convert to
    // it) must fit the budget: `from_decoder` does not check `max_alloc` by itself.
    let (w, h) = dec.dimensions();
    let need = dec
        .total_bytes()
        .saturating_add(u64::from(w) * u64::from(h) * 4);
    let mut l = limits(budget);
    l.reserve(need)
        .map_err(|e| att_err(format!("image: {e}")))?;
    dec.set_limits(l)
        .map_err(|e| att_err(format!("image: {e}")))?;
    let orientation = dec.orientation().ok();
    let mut img =
        image::DynamicImage::from_decoder(dec).map_err(|e| att_err(format!("image: {e}")))?;
    if let Some(o) = orientation {
        img.apply_orientation(o);
    }
    Ok(img)
}

fn encode(img: &image::DynamicImage, format: image::ImageFormat) -> Result<Vec<u8>> {
    let mut out = std::io::Cursor::new(Vec::new());
    match format {
        image::ImageFormat::Jpeg => {
            let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 90);
            img.to_rgb8()
                .write_with_encoder(enc)
                .map_err(|e| att_err(format!("image: {e}")))?;
        }
        f => {
            // 8 bits per channel, like Go's encoders (keeps previews small).
            let img = if img.color().has_alpha() {
                image::DynamicImage::ImageRgba8(img.to_rgba8())
            } else {
                image::DynamicImage::ImageRgb8(img.to_rgb8())
            };
            img.write_to(&mut out, f)
                .map_err(|e| att_err(format!("image: {e}")))?
        }
    }
    Ok(out.into_inner())
}

/// `previewImage`: resized with a bicubic filter; PNG for PNG and icons, JPEG (q90) otherwise.
fn preview_image(data: &[u8], mime: &str) -> Result<(Metadata, Preview)> {
    let img = decode(data, MAX_IMAGE_ALLOC)?;
    let (w, h) = (img.width(), img.height());
    let (pw, ph) = preview_dims(w, h);
    let small = if (pw, ph) == (w, h) {
        img
    } else {
        img.resize_exact(pw, ph, image::imageops::FilterType::CatmullRom)
    };
    let (format, ptype) = match mime {
        "image/png" | "image/x-icon" | "image/vnd.microsoft.icon" => {
            (image::ImageFormat::Png, "image/png")
        }
        _ => (image::ImageFormat::Jpeg, "image/jpeg"),
    };
    Ok((
        Metadata::Image {
            width: w as i64,
            height: h as i64,
        },
        Preview {
            data: encode(&small, format)?,
            mime_type: ptype.into(),
            metadata: Metadata::Image {
                width: pw as i64,
                height: ph as i64,
            },
        },
    ))
}

/// `previewGIF`: multi-frame GIFs under 10 MiB are their own preview; otherwise the first frame
/// resized (a still GIF).
fn preview_gif(data: &[u8]) -> Result<(Metadata, Preview)> {
    use image::AnimationDecoder;
    let mut dec = image::codecs::gif::GifDecoder::new(std::io::Cursor::new(data))
        .map_err(|e| att_err(format!("gif: {e}")))?;
    image::ImageDecoder::set_limits(&mut dec, limits(MAX_IMAGE_ALLOC))
        .map_err(|e| att_err(format!("gif: {e}")))?;
    let (w, h) = image::ImageDecoder::dimensions(&dec);
    let mut frames = 0u32;
    let mut duration_ms = 0i64;
    let mut first = None;
    for f in dec.into_frames() {
        let f = f.map_err(|e| att_err(format!("gif: {e}")))?;
        frames += 1;
        let (n, d) = f.delay().numer_denom_ms();
        // Go sums the 1/100 s delays.
        duration_ms += (n / d.max(1)) as i64 / 10 * 10;
        if first.is_none() {
            first = Some(f.into_buffer());
        }
        if frames > 1 && data.len() >= GIF_RAW_PREVIEW {
            break;
        }
    }
    let first = first.ok_or_else(|| att_err("no image frames in GIF"))?;
    if frames > 1 && data.len() < GIF_RAW_PREVIEW {
        let md = Metadata::Video {
            width: w as i64,
            height: h as i64,
            duration_ms,
            is_audio: false,
        };
        return Ok((
            md.clone(),
            Preview {
                data: data.to_vec(),
                mime_type: "image/gif".into(),
                metadata: md,
            },
        ));
    }
    let img = image::DynamicImage::ImageRgba8(first);
    let (pw, ph) = preview_dims(w, h);
    let small = img.resize_exact(pw, ph, image::imageops::FilterType::CatmullRom);
    let base = if frames > 1 {
        Metadata::Video {
            width: w as i64,
            height: h as i64,
            duration_ms,
            is_audio: false,
        }
    } else {
        Metadata::Image {
            width: w as i64,
            height: h as i64,
        }
    };
    Ok((
        base,
        Preview {
            data: encode(&small, image::ImageFormat::Gif)?,
            mime_type: "image/gif".into(),
            metadata: Metadata::Image {
                width: pw as i64,
                height: ph as i64,
            },
        },
    ))
}

/// `previewVideoBlank`: without a video decoder Go uploads a black 300x150 PNG and marks the
/// object as a video of 1 ms.
fn preview_video_blank() -> Result<(Metadata, Preview)> {
    let img = image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
        300,
        150,
        image::Rgba([0, 0, 0, 255]),
    ));
    Ok((
        Metadata::Video {
            width: 300,
            height: 150,
            duration_ms: 1,
            is_audio: false,
        },
        Preview {
            data: encode(&img, image::ImageFormat::Png)?,
            mime_type: "image/png".into(),
            metadata: Metadata::Image {
                width: 300,
                height: 150,
            },
        },
    ))
}

/// `PreprocessAsset` for a file: its content type and, for images (and videos), a preview.
/// Images that cannot be decoded just get no preview, as in Go. Blocking (reads and decodes).
pub fn preprocess(path: &Path) -> Result<Prepared> {
    let filename = path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(preprocess_open(std::fs::File::open(path)?, &filename)?.0)
}

/// Prepare the exact opened file that will be uploaded. Reopening its path could
/// describe a different image after an editor atomically replaces that path.
fn preprocess_open(mut f: std::fs::File, filename: &str) -> Result<(Prepared, std::fs::File, u64)> {
    use std::io::{Read, Seek};
    let metadata = f.metadata()?;
    if !metadata.is_file() { return Err(att_err("not a file")); }
    let size = metadata.len();
    let mut head = Vec::with_capacity(512);
    (&mut f).take(512).read_to_end(&mut head)?;
    let mime = detect_mime(&head, filename);
    let mut p = Prepared {
        mime_type: mime.clone(),
        ..Default::default()
    };
    let made = match mime.as_str() {
        "image/jpeg" | "image/png" | "image/vnd.microsoft.icon" | "image/x-icon" | "image/gif"
            if size <= MAX_PREVIEW_SOURCE =>
        {
            f.rewind()?;
            let mut data = Zeroizing::new(Vec::new());
            // The file can grow after metadata was read. Keep the existing source
            // budget as a read bound as well, then leave oversized images unpreviewed.
            (&mut f).take(MAX_PREVIEW_SOURCE + 1).read_to_end(&mut data)?;
            if data.len() as u64 > MAX_PREVIEW_SOURCE {
                None
            } else if mime == "image/gif" {
                Some(preview_gif(&data))
            } else {
                Some(preview_image(&data, &mime))
            }
        }
        m if m.starts_with("video") => Some(preview_video_blank()),
        _ => None,
    };
    if let Some(Ok((md, preview))) = made {
        p.metadata = md;
        p.preview = Some(preview);
    }
    f.rewind()?;
    Ok((p, f, size))
}

/// A received preview (or image) decoded for display: RGBA pixels, scaled down to a sane size.
/// Size and allocation limits guard against decompression bombs.
pub fn decode_for_display(data: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    if data.len() as i64 > MAX_PREVIEW_BYTES {
        return Err(att_err("image too large"));
    }
    let mut img = decode(data, MAX_DISPLAY_ALLOC)?;
    if img.width() > MAX_DISPLAY_SIDE || img.height() > MAX_DISPLAY_SIDE {
        img = img.resize(
            MAX_DISPLAY_SIDE,
            MAX_DISPLAY_SIDE,
            image::imageops::FilterType::Triangle,
        );
    }
    let rgba = img.to_rgba8();
    Ok((rgba.width(), rgba.height(), rgba.into_raw()))
}

/// Images decoded for display at a time: each may take up to its allocation budget.
static DECODERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
/// A local file larger than this gets no preview in the attach dialog.
const MAX_LOCAL_PREVIEW_FILE: u64 = 64 * 1024 * 1024;
/// Pixel memory for decoding one local image for the attach dialog.
const MAX_LOCAL_PREVIEW_ALLOC: u64 = 256 * 1024 * 1024;

async fn bounded<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    let permit = DECODERS
        .acquire()
        .await
        .map_err(|_| att_err("image decoder closed"))?;
    // The permit lives as long as the decoding itself, even if the caller is cancelled.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| att_err(format!("image decoder: {e}")))?
}

/// Pixel memory for decoding a profile picture (a 192x192 one needs 144 KiB).
const MAX_AVATAR_ALLOC: u64 = 16 * 1024 * 1024;
/// The largest profile picture side decoded.
const MAX_AVATAR_SIDE: u32 = 1024;

/// A profile picture decoded for display, on the shared, bounded decoder pool: PNG, JPEG or
/// WebP only (no GIF), at most [`crate::avatars::MAX_BYTES`] and 1024x1024, scaled down to
/// [`crate::avatars::SIDE`] square. RGBA pixels.
pub async fn decode_avatar(data: Vec<u8>) -> Result<(u32, u32, Vec<u8>)> {
    bounded(move || {
        if data.len() > crate::avatars::MAX_BYTES {
            return Err(att_err("avatar too large"));
        }
        match image::guess_format(&data) {
            Ok(image::ImageFormat::Png | image::ImageFormat::Jpeg | image::ImageFormat::WebP) => {}
            _ => return Err(att_err("avatar: unsupported format")),
        }
        let mut img = decode(&data, MAX_AVATAR_ALLOC)?;
        if img.width() > MAX_AVATAR_SIDE
            || img.height() > MAX_AVATAR_SIDE
            || img.width() == 0
            || img.height() == 0
        {
            return Err(att_err("avatar: bad dimensions"));
        }
        img = square_avatar(img);
        let rgba = img.to_rgba8();
        Ok((rgba.width(), rgba.height(), rgba.into_raw()))
    })
    .await
}

/// The centered square of `img`, cropped first (so nothing is scaled up on the way: a 1x1024
/// picture becomes 1x1, not 96x98304), then scaled down to [`crate::avatars::SIDE`] if larger.
fn square_avatar(img: image::DynamicImage) -> image::DynamicImage {
    let s = img.width().min(img.height());
    let sq = img.crop_imm((img.width() - s) / 2, (img.height() - s) / 2, s, s);
    let side = crate::avatars::SIDE;
    if s > side {
        sq.resize_exact(side, side, image::imageops::FilterType::Triangle)
    } else {
        sq
    }
}

/// `decode_for_display` on the shared, bounded decoder pool (off the async threads).
pub async fn decode_preview(data: Zeroizing<Vec<u8>>) -> Result<(u32, u32, Vec<u8>)> {
    bounded(move || decode_for_display(&data)).await
}

/// A preview of a local image for the attach dialog, on the same bounded pool: the file is
/// size-checked, decoded within a budget and scaled to at most 640x640.
pub async fn decode_local_preview(path: PathBuf) -> Result<(u32, u32, Vec<u8>)> {
    local_preview(path, None).await
}

pub async fn decode_local_preview_versioned(path: PathBuf, expected: FileVersion) -> Result<(u32, u32, Vec<u8>)> {
    local_preview(path, Some(expected)).await
}

async fn local_preview(path: PathBuf, expected: Option<FileVersion>) -> Result<(u32, u32, Vec<u8>)> {
    bounded(move || {
        use std::io::Read;
        let mut file = std::fs::File::open(&path)?;
        let metadata = file.metadata()?;
        let version = expected.unwrap_or_else(|| FileVersion::from_metadata(&metadata));
        version.check(&metadata)?;
        if metadata.len() > MAX_LOCAL_PREVIEW_FILE {
            return Err(att_err("too large for a preview"));
        }
        let mut data = Zeroizing::new(Vec::new());
        (&mut file).take(MAX_LOCAL_PREVIEW_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_LOCAL_PREVIEW_FILE { return Err(att_err("too large for a preview")); }
        let mut img = decode(&data, MAX_LOCAL_PREVIEW_ALLOC)?;
        if img.width() > PREVIEW_SIZE || img.height() > PREVIEW_SIZE {
            img = img.resize(
                PREVIEW_SIZE,
                PREVIEW_SIZE,
                image::imageops::FilterType::Triangle,
            );
        }
        version.check(&file.metadata()?)?;
        let rgba = img.to_rgba8();
        Ok((rgba.width(), rgba.height(), rgba.into_raw()))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    static FILE_UPLOAD_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[cfg(unix)]
    #[test]
    fn upload_preprocessing_uses_the_opened_image_after_its_path_is_atomically_replaced() {
        use std::io::{Read, Seek};
        let directory = std::env::temp_dir().join(format!("kb-upload-snapshot-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("image.png");
        let replacement_path = directory.join("replacement");
        let original = image::DynamicImage::ImageRgba8(image::ImageBuffer::from_pixel(6, 4, image::Rgba([255, 0, 0, 255])));
        let replacement = image::DynamicImage::ImageRgb8(image::ImageBuffer::from_pixel(11, 7, image::Rgb([0, 0, 255])));
        let original_bytes = encode(&original, image::ImageFormat::Png).unwrap();
        let replacement_bytes = encode(&replacement, image::ImageFormat::Jpeg).unwrap();
        std::fs::write(&path, &original_bytes).unwrap();
        std::fs::write(&replacement_path, &replacement_bytes).unwrap();
        let opened = std::fs::File::open(&path).unwrap();
        std::fs::rename(&replacement_path, &path).unwrap();

        let (prepared, mut source, size) = preprocess_open(opened, "image.png").unwrap();
        assert_eq!(size, original_bytes.len() as u64);
        assert_eq!(prepared.mime_type, "image/png");
        assert!(matches!(prepared.metadata, Metadata::Image { width: 6, height: 4 }));
        let preview = image::load_from_memory(&prepared.preview.unwrap().data).unwrap().to_rgba8();
        assert_eq!(preview.dimensions(), (6, 4));
        assert_eq!(preview.get_pixel(0, 0).0, [255, 0, 0, 255]);
        assert_eq!(source.stream_position().unwrap(), 0, "preprocessing must rewind the actual upload source");
        let mut uploaded = Vec::new();
        source.read_to_end(&mut uploaded).unwrap();
        assert_eq!(uploaded, original_bytes);
        assert_eq!(std::fs::read(&path).unwrap(), replacement_bytes);
        assert_eq!(preprocess(&path).unwrap().mime_type, "image/jpeg", "the path now names a different file");
        drop(source);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn preprocessing_without_a_preview_rewinds_the_same_upload_source() {
        use std::io::{Read, Seek};
        let path = std::env::temp_dir().join(format!("kb-upload-text-{}.txt", hex::encode(random_bytes::<8>())));
        let text = b"plain attachment contents";
        std::fs::write(&path, text).unwrap();
        let (prepared, mut source, size) = preprocess_open(std::fs::File::open(&path).unwrap(), "file.txt").unwrap();
        assert!(prepared.preview.is_none());
        assert_eq!(size, text.len() as u64);
        assert_eq!(source.stream_position().unwrap(), 0);
        let mut uploaded = Vec::new();
        source.read_to_end(&mut uploaded).unwrap();
        assert_eq!(uploaded, text);
        drop(source);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn full_file_uploads_wait_before_io_and_cancel_without_losing_capacity() {
        let _serialized = FILE_UPLOAD_TESTS.lock().await;
        let held = FILE_UPLOADS.acquire_many(MAX_FILE_UPLOADS as u32).await.unwrap();
        let (rpc, _server) = Rpc::test_connection();
        let progress = |_, _| {};
        // Even invalid input cannot start file/network work before a whole-upload slot.
        let waiting = upload_file(&rpc, &[], &[], Path::new(""), "", &progress);
        assert!(tokio::time::timeout(Duration::from_millis(20), waiting).await.is_err());
        assert_eq!(FILE_UPLOADS.available_permits(), 0);
        drop(held);
        // Cancellation removed the queued waiter; an error after admission returns its slot.
        let error = upload_file(&rpc, &[], &[], Path::new(""), "", &progress).await;
        assert!(error.is_err());
        assert_eq!(FILE_UPLOADS.available_permits(), MAX_FILE_UPLOADS);

        // The client's admitted path shares its slot rather than trying to acquire a
        // second one, and returning from it leaves the slot with the caller for posting.
        let admitted = upload_slot().await.unwrap();
        let other = FILE_UPLOADS.acquire().await.unwrap();
        let error = tokio::time::timeout(
            Duration::from_millis(20),
            upload_file_in_slot(&rpc, &[], &[], Path::new(""), "", &progress, &admitted, None),
        )
        .await
        .expect("an admitted upload must not acquire another slot");
        assert!(error.is_err());
        assert_eq!(FILE_UPLOADS.available_permits(), 0);
        drop(other);
        drop(admitted);
        assert_eq!(FILE_UPLOADS.available_permits(), MAX_FILE_UPLOADS);
    }

    #[tokio::test]
    async fn a_queued_upload_rejects_a_source_replaced_before_admission() {
        let _serialized = FILE_UPLOAD_TESTS.lock().await;
        use futures_util::FutureExt;
        let directory = std::env::temp_dir().join(format!("kb-queued-source-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("selected.txt");
        std::fs::write(&path, b"the selected contents").unwrap();
        let version = FileVersion::from_metadata(&std::fs::metadata(&path).unwrap());
        let held = FILE_UPLOADS.acquire_many(MAX_FILE_UPLOADS as u32).await.unwrap();
        let (rpc, _server) = Rpc::test_connection();
        let progress = |_, _| {};
        let queued = async {
            let slot = upload_slot().await?;
            upload_file_in_slot(&rpc, &[], &[], &path, "", &progress, &slot, Some(version)).await
        };
        tokio::pin!(queued);
        assert!(queued.as_mut().now_or_never().is_none());
        std::fs::write(&path, b"a later export over the queued path").unwrap();
        drop(held);
        let error = tokio::time::timeout(Duration::from_secs(5), queued).await.unwrap().unwrap_err();
        assert!(error.to_string().contains("file changed"), "reject before asking the RPC connection for upload parameters: {error}");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn upload_versions_notice_same_length_changes_to_an_open_source() {
        let path = std::env::temp_dir().join(format!("kb-source-version-{}", hex::encode(random_bytes::<8>())));
        std::fs::write(&path, b"old content").unwrap();
        let opened = std::fs::File::open(&path).unwrap();
        let version = FileVersion::from_metadata(&opened.metadata().unwrap());
        std::fs::write(&path, b"new content").unwrap();
        let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        writer.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(123)).unwrap();
        assert!(version.check(&opened.metadata().unwrap()).is_err());
        drop((opened, writer));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn avatars_crop_before_scaling() {
        let tall = image::DynamicImage::new_rgba8(1, 1024);
        let sq = square_avatar(tall);
        assert_eq!((sq.width(), sq.height()), (1, 1));
        let wide = image::DynamicImage::new_rgba8(1000, 300);
        let sq = square_avatar(wide);
        assert_eq!((sq.width(), sq.height()), (crate::avatars::SIDE, crate::avatars::SIDE));
        let small = square_avatar(image::DynamicImage::new_rgba8(40, 50));
        assert_eq!((small.width(), small.height()), (40, 40));
    }

    #[test]
    fn avatars_refuse_gif_and_oversized() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let png = |w, h| {
            let mut out = std::io::Cursor::new(Vec::new());
            image::DynamicImage::new_rgba8(w, h).write_to(&mut out, image::ImageFormat::Png).unwrap();
            out.into_inner()
        };
        let (w, h, px) = rt.block_on(decode_avatar(png(192, 192))).unwrap();
        assert_eq!((w, h, px.len()), (96, 96, 96 * 96 * 4));
        assert!(rt.block_on(decode_avatar(png(2000, 10))).is_err());
        assert!(rt.block_on(decode_avatar(b"GIF89a\x01\x00\x01\x00".to_vec())).is_err());
    }

    fn sealed(plain: &[u8], key: &[u8; 32], signer: &SigningKey, nonce: &[u8; 16]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunks: Vec<&[u8]> = plain.chunks(CHUNK).collect();
        if plain.len().is_multiple_of(CHUNK) {
            chunks.push(&[]);
        }
        for (i, c) in chunks.into_iter().enumerate() {
            out.extend(seal_chunk(key, signer, nonce, i as u64, c));
        }
        out
    }

    fn asset_for(
        plain: &[u8],
        ct: &[u8],
        key: &[u8; 32],
        signer: &SigningKey,
        nonce: &[u8; 16],
    ) -> Asset {
        Asset {
            size: ct.len() as i64,
            key: key.to_vec(),
            verify_key: signer.public().to_vec(),
            enc_hash: Sha256::digest(ct).to_vec(),
            pt_hash: Sha256::digest(plain).to_vec(),
            nonce: nonce.to_vec(),
            path: "x".into(),
            ..Default::default()
        }
    }

    #[test]
    fn sizes_match_go() {
        for n in [
            0u64,
            1,
            CHUNK as u64 - 1,
            CHUNK as u64,
            CHUNK as u64 + 1,
            5 * CHUNK as u64 + 7,
        ] {
            let s = sealed_size(n);
            assert_eq!(plaintext_size(s), n, "{n}");
        }
        assert_eq!(sealed_size(0), 80);
        assert_eq!(sealed_size(CHUNK as u64), PACKET as u64 + 80);
    }

    #[tokio::test]
    async fn encoder_matches_whole_seal_and_decoder_streams() {
        for len in [0usize, 5, CHUNK, CHUNK + 3, 2 * CHUNK] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            let key = [3u8; 32];
            let signer = SigningKey::from_seed(&[9u8; 32]);
            let nonce = task_nonce(&[1; 16], false);
            let mut enc = Encoder {
                src: std::io::Cursor::new(plain.clone()),
                remaining: len as u64,
                key: Zeroizing::new(key),
                signer: signer.clone(),
                nonce,
                index: 0,
                done: false,
                pt_hash: Sha256::new(),
            };
            let mut ct = Vec::new();
            while let Some(p) = enc.next().await.unwrap() {
                ct.extend(p);
            }
            assert_eq!(ct, sealed(&plain, &key, &signer, &nonce));
            assert_eq!(ct.len() as u64, sealed_size(len as u64));
            let a = asset_for(&plain, &ct, &key, &signer, &nonce);
            assert_eq!(&open_asset(&a, &ct).unwrap()[..], &plain[..]);
            // Streamed in odd pieces.
            let mut d = Decoder::new(&key, &signer.public(), nonce).unwrap();
            let mut out = Vec::new();
            for piece in ct.chunks(77_777) {
                out.extend_from_slice(&d.write(piece).unwrap());
            }
            out.extend_from_slice(&d.finish().unwrap());
            assert_eq!(out, plain);
        }
    }

    #[test]
    fn tampering_is_detected() {
        let plain = vec![42u8; CHUNK + 10];
        let key = [1u8; 32];
        let signer = SigningKey::from_seed(&[2u8; 32]);
        let nonce = NONCE_CONST;
        let ct = sealed(&plain, &key, &signer, &nonce);
        let mut a = asset_for(&plain, &ct, &key, &signer, &nonce);
        a.nonce.clear(); // constant nonce
        assert!(open_asset(&a, &ct).is_ok());
        // Truncated to the full packets only: no terminal chunk.
        assert!(open_asset(&a, &ct[..PACKET]).is_err());
        // A flipped bit.
        let mut bad = ct.clone();
        bad[100] ^= 1;
        assert!(open_asset(&a, &bad).is_err());
        // Wrong verify key: a different signer with the same secretbox key.
        let other = SigningKey::from_seed(&[3u8; 32]);
        let forged = sealed(&plain, &key, &other, &nonce);
        let mut fa = asset_for(&plain, &forged, &key, &signer, &nonce);
        fa.nonce.clear();
        assert!(open_asset(&fa, &forged).is_err());
        // Hash mismatch.
        let mut h = a.clone();
        h.enc_hash[0] ^= 1;
        assert!(open_asset(&h, &ct).is_err());
        let mut h = a.clone();
        h.pt_hash[0] ^= 1;
        assert!(open_asset(&h, &ct).is_err());
        // No hash at all: refused.
        let mut h = a.clone();
        h.enc_hash.clear();
        assert!(open_asset(&h, &ct).is_err());
    }

    #[test]
    fn asset_roundtrips_through_msgpack() {
        let a = Asset {
            filename: "a.png".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.amazonaws.com".into(),
            bucket: "b".into(),
            path: "p".into(),
            size: 100,
            mime_type: "image/png".into(),
            enc_hash: vec![1; 32],
            pt_hash: vec![2; 32],
            key: vec![3; 32],
            verify_key: vec![4; 32],
            title: "t".into(),
            nonce: vec![5; 16],
            metadata: Metadata::Image {
                width: 3,
                height: 4,
            },
            tag: 0,
        };
        let v = msgpack::decode(&msgpack::encode(&a.to_value())).unwrap();
        assert_eq!(Asset::from_value(&v), a);
        let body = attachment_body(&a, Some(&a));
        let att = Attachment::from_value(msgpack::get(&body, "attachment").unwrap());
        assert!(att.uploaded);
        assert_eq!(att.preview_asset(), Some(&a));
        assert_eq!(att.meta().size, plaintext_size(100));
    }

    #[test]
    fn s3_signing_string_matches_goamz() {
        let headers = vec![
            ("Content-MD5", "bWQ1".to_string()),
            ("x-amz-security-token", "tok".to_string()),
            ("Date", "Mon, 02 Jan 2006 15:04:05 UTC".to_string()),
        ];
        let q = [
            ("uploadId", "U".to_string()),
            ("partNumber", "3".to_string()),
        ];
        assert_eq!(
            string_to_sign("PUT", &headers, "/bucket/key", &q),
            "PUT\nbWQ1\n\nMon, 02 Jan 2006 15:04:05 UTC\nx-amz-security-token:tok\n/bucket/key?partNumber=3&uploadId=U"
        );
        assert_eq!(
            string_to_sign("POST", &[], "/b/k", &[("uploads", String::new())]),
            "POST\n\n\n\n/b/k?uploads"
        );
        assert_eq!(
            http_date(std::time::UNIX_EPOCH + Duration::from_secs(1136214245)),
            "Mon, 02 Jan 2006 15:04:05 UTC"
        );
    }

    #[test]
    fn endpoints_are_restricted() {
        assert!(check_endpoint("https://s3.amazonaws.com").is_ok());
        assert!(check_endpoint("https://s3-us-west-2.amazonaws.com").is_ok());
        assert!(check_endpoint("https://s3.us-east-1.amazonaws.com/").is_ok());
        assert!(check_endpoint("http://s3.amazonaws.com").is_err());
        assert!(check_endpoint("https://evil.com").is_err());
        assert!(check_endpoint("https://s3.amazonaws.com.evil.com").is_err());
        assert!(check_endpoint("https://ec2.amazonaws.com").is_err());
        assert!(check_endpoint("https://evil.com:@s3.amazonaws.com").is_err());
        assert!(check_endpoint("https://s3.amazonaws.com:x@evil.com").is_err());
        assert!(check_endpoint("https://s3.amazonaws.com@evil.com").is_err());
        assert!(check_endpoint("https://user@s3.amazonaws.com").is_err());
        assert!(check_endpoint("https://s3.amazonaws.com:8443").is_err());
        assert!(check_endpoint("https://s3.amazonaws.com/x").is_err());
        assert!(check_endpoint("https://s3.amazonaws.com\\@evil.com").is_err());
        assert!(check_url("https://kb-chat.s3.amazonaws.com/a/b?uploads=").is_ok());
        assert!(check_url("https://evil.com/x.s3.amazonaws.com").is_err());
    }

    #[test]
    fn numbered_names() {
        assert_eq!(numbered("a.txt", 0), "a.txt");
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("README", 1), "README (1)");
    }

    #[tokio::test]
    async fn only_owned_files_are_cleaned_up() {
        let dir = std::env::temp_dir().join(format!(
            "kb-owned-{}",
            hex::encode(crate::crypto::random_bytes::<6>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.bin");
        // Reserving fails on an existing file (never overwritten).
        std::fs::write(&p, b"theirs").unwrap();
        assert!(Owned::create(p.clone()).await.is_err());
        std::fs::remove_file(&p).unwrap();
        // Ours is removed on drop...
        let (o, _) = Owned::create(p.clone()).await.unwrap();
        drop(o);
        assert!(!p.exists());
        // ...but not once something else replaced it.
        let (o, _) = Owned::create(p.clone()).await.unwrap();
        let other = dir.join("other");
        std::fs::write(&other, b"theirs").unwrap();
        std::fs::rename(&other, &p).unwrap();
        drop(o);
        assert_eq!(std::fs::read(&p).unwrap(), b"theirs");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn canceling_a_queued_output_reservation_does_not_leave_files_behind() {
        use std::future::Future;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
        runtime.block_on(async {
            for mode in [SaveMode::New, SaveMode::Unique, SaveMode::Replace] {
                let directory = std::env::temp_dir().join(format!("kb-canceled-reservation-{}", hex::encode(random_bytes::<8>())));
                std::fs::create_dir(&directory).unwrap();
                let destination = directory.join("download.bin");
                if mode == SaveMode::Replace { std::fs::write(&destination, b"existing file").unwrap(); }
                let (release, blocked) = std::sync::mpsc::channel();
                let (entered, waiting) = tokio::sync::oneshot::channel();
                let blocker = tokio::task::spawn_blocking(move || {
                    let _ = entered.send(());
                    let _ = blocked.recv();
                });
                tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap().unwrap();
                let (admitted, queued) = tokio::sync::oneshot::channel();
                let path = destination.clone();
                let reservation = tokio::spawn(async move {
                    let opening = OutputFile::create(&path, mode);
                    tokio::pin!(opening);
                    let mut admitted = Some(admitted);
                    std::future::poll_fn(|context| {
                        let result = opening.as_mut().poll(context);
                        // The real create future was polled with the sole blocking
                        // worker occupied, so its filesystem operation is now queued.
                        if let Some(admitted) = admitted.take() { let _ = admitted.send(()); }
                        result
                    }).await
                });
                tokio::time::timeout(Duration::from_secs(5), queued).await.unwrap().unwrap();
                reservation.abort();
                assert!(matches!(reservation.await, Err(error) if error.is_cancelled()));
                // This fence follows the queued reservation on the single blocking
                // worker. Wait until it actually finished before checking cleanup.
                let finished = tokio::task::spawn_blocking(|| ());
                release.send(()).unwrap();
                blocker.await.unwrap();
                tokio::time::timeout(Duration::from_secs(5), finished).await.unwrap().unwrap();
                if mode == SaveMode::Replace {
                    assert_eq!(std::fs::read(&destination).unwrap(), b"existing file");
                    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1, "no orphan .part file");
                } else {
                    assert!(!destination.exists());
                    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0, "no orphan reservation");
                }
                std::fs::remove_dir_all(directory).unwrap();
            }
        });
    }

    #[tokio::test]
    async fn new_mode_never_overwrites() {
        let dir = std::env::temp_dir().join(format!(
            "kb-new-{}",
            hex::encode(crate::crypto::random_bytes::<6>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.txt");
        // Concurrent saves remain private until commit; only one can publish.
        let mut first = OutputFile::create(&p, SaveMode::New).await.unwrap();
        let mut second = OutputFile::create(&p, SaveMode::New).await.unwrap();
        assert!(!p.exists(), "partial plaintext is not exposed at the chosen name");
        use tokio::io::AsyncWriteExt;
        first.file().write_all(b"ours").await.unwrap();
        second.file().write_all(b"second").await.unwrap();
        assert_eq!(first.commit().await.unwrap(), p);
        assert!(second.commit().await.is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"ours");
        assert!(OutputFile::create(&p, SaveMode::New).await.is_err());
        // A document saved while downloading is never overwritten or mixed with ours.
        let r = dir.join("r.txt");
        let mut dl = OutputFile::create(&r, SaveMode::New).await.unwrap();
        dl.file().write_all(b"ours").await.unwrap();
        std::fs::write(&r, b"theirs").unwrap();
        assert!(dl.commit().await.is_err());
        assert_eq!(std::fs::read(&r).unwrap(), b"theirs");
        let u = dir.join("u.txt");
        let mut dl = OutputFile::create(&u, SaveMode::Unique).await.unwrap();
        dl.file().write_all(b"verified attachment").await.unwrap();
        std::fs::write(&u, b"theirs").unwrap();
        let published = dl.commit().await.unwrap();
        assert_eq!(published, dir.join("u (1).txt"));
        assert_eq!(std::fs::read(&u).unwrap(), b"theirs");
        assert_eq!(std::fs::read(published).unwrap(), b"verified attachment");
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 4, "{names:?}");
        // A cancelled one leaves nothing behind.
        let q = dir.join("y.txt");
        drop(OutputFile::create(&q, SaveMode::New).await.unwrap());
        assert!(!q.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn canceling_a_new_download_preserves_a_document_saved_in_place() {
        use tokio::io::AsyncWriteExt;
        let dir = std::env::temp_dir().join(format!("kb-in-place-save-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir(&dir).unwrap();
        for mode in [SaveMode::New, SaveMode::Unique] {
            let dest = dir.join("report.csv");
            let mut download = OutputFile::create(&dest, mode).await.unwrap();
            download.file().write_all(b"partial download").await.unwrap();
            // Ordinary export truncates the existing inode, if the download exposed it.
            std::fs::write(&dest, b"document saved by another app").unwrap();
            drop(download);
            assert_eq!(std::fs::read(&dest).unwrap(), b"document saved by another app");
            std::fs::remove_file(dest).unwrap();
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        }
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn canceling_a_queued_final_save_does_not_replace_the_existing_file() {
        use std::future::Future;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
        runtime.block_on(async {
            let directory = std::env::temp_dir().join(format!("kb-canceled-publish-{}", hex::encode(random_bytes::<8>())));
            std::fs::create_dir(&directory).unwrap();
            let destination = directory.join("report.txt");
            std::fs::write(&destination, b"existing file").unwrap();
            let mut download = OutputFile::create(&destination, SaveMode::Replace).await.unwrap();
            download.file().write_all(b"verified attachment").await.unwrap();
            download.file().sync_all().await.unwrap();
            let (target, version) = download.rename_to.take().unwrap();
            let (release, blocked) = std::sync::mpsc::channel();
            let (entered, waiting) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || { let _ = entered.send(()); let _ = blocked.recv(); });
            waiting.await.unwrap();
            let (admitted, queued) = tokio::sync::oneshot::channel();
            let publication = tokio::spawn(async move {
                let publishing = download.replace(target, version);
                tokio::pin!(publishing);
                let mut admitted = Some(admitted);
                std::future::poll_fn(|context| {
                    let result = publishing.as_mut().poll(context);
                    if let Some(admitted) = admitted.take() { let _ = admitted.send(()); }
                    result
                }).await
            });
            queued.await.unwrap();
            publication.abort();
            assert!(publication.await.unwrap_err().is_cancelled());
            let finished = tokio::task::spawn_blocking(|| ());
            release.send(()).unwrap();
            blocker.await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), finished).await.unwrap().unwrap();
            assert_eq!(std::fs::read(destination).unwrap(), b"existing file");
            assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
            std::fs::remove_dir_all(directory).unwrap();
        });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn save_as_does_not_replace_a_destination_created_during_download() {
        use tokio::io::AsyncWriteExt;
        let directory = std::env::temp_dir().join(format!("kb-save-consent-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir(&directory).unwrap();
        let destination = directory.join("report.txt");
        let mut download = OutputFile::create(&destination, SaveMode::Replace).await.unwrap();
        download.file().write_all(b"downloaded attachment").await.unwrap();
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&destination) {
            Ok(mut other) => {
                std::io::Write::write_all(&mut other, b"a document saved meanwhile").unwrap();
                assert!(download.commit().await.is_err(), "late files were not included in replacement consent");
                assert_eq!(std::fs::read(&destination).unwrap(), b"a document saved meanwhile");
            }
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists, "reserving a new destination is also safe");
                assert_eq!(download.commit().await.unwrap(), destination);
                assert_eq!(std::fs::read(&destination).unwrap(), b"downloaded attachment");
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn save_as_rechecks_the_existing_destination_before_publishing() {
        use tokio::io::AsyncWriteExt;
        let directory = std::env::temp_dir().join(format!("kb-save-replaced-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir(&directory).unwrap();
        let destination = directory.join("report.txt");
        std::fs::write(&destination, b"old consented document").unwrap();
        let mut download = OutputFile::create(&destination, SaveMode::Replace).await.unwrap();
        download.file().write_all(b"downloaded attachment").await.unwrap();
        std::fs::write(&destination, b"another save changed this document").unwrap();
        assert!(download.commit().await.is_err(), "replacement consent does not cover changed contents");
        assert_eq!(std::fs::read(&destination).unwrap(), b"another save changed this document");
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1, "the rejected temporary is cleaned up");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replacing_a_full_length_filename_preserves_the_old_file_until_commit() {
        use tokio::io::AsyncWriteExt;
        let directory = std::env::temp_dir().join(format!("kb-long-download-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir(&directory).unwrap();
        let destination = directory.join(format!("{}.txt", "a".repeat(251)));
        std::fs::write(&destination, b"existing file").unwrap();

        let mut canceled = OutputFile::create(&destination, SaveMode::Replace).await.unwrap();
        canceled.file().write_all(b"partial new file").await.unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing file");
        drop(canceled);
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing file");
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1, "cancellation removes the temporary sibling");

        let mut completed = OutputFile::create(&destination, SaveMode::Replace).await.unwrap();
        completed.file().write_all(b"verified new file").await.unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing file");
        assert_eq!(completed.commit().await.unwrap(), destination);
        assert_eq!(std::fs::read(&destination).unwrap(), b"verified new file");
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1, "commit leaves only the destination");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unique_downloads_keep_full_length_names_with_suffixes_without_overwriting() {
        use tokio::io::AsyncWriteExt;
        let directory = std::env::temp_dir().join(format!("kb-long-unique-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir(&directory).unwrap();
        for (name, ordinary_extension) in [
            (format!("{}.txt", "a".repeat(251)), true),
            (format!("{}a.png", "é".repeat(125)), true),
            (format!("x.{}", "e".repeat(253)), false),
        ] {
            assert_eq!(name.len(), 255);
            let original = directory.join(&name);
            std::fs::write(&original, b"existing file").unwrap();
            for n in 1..=2 {
                let mut download = OutputFile::create(&original, SaveMode::Unique).await.unwrap();
                let contents = format!("new file {n}");
                download.file().write_all(contents.as_bytes()).await.unwrap();
                assert_eq!(std::fs::read(&original).unwrap(), b"existing file");
                let candidate = download.commit().await.unwrap();
                let basename = candidate.file_name().unwrap().to_str().unwrap();
                assert!(basename.len() <= 255);
                assert!(basename.contains(&format!(" ({n})")), "the collision suffix remains distinct");
                assert_ne!(candidate, original);
                if ordinary_extension { assert_eq!(candidate.extension(), original.extension()); }
                assert_eq!(std::fs::read(&candidate).unwrap(), contents.as_bytes());
                assert_eq!(std::fs::read(&original).unwrap(), b"existing file");
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn numbered_download_names_reserve_room_for_every_collision_suffix() {
        for name in [format!("{}a.png", "é".repeat(125)), format!("x.{}", "e".repeat(253))] {
            for n in [1, 9, 10, 99, 100, 999, 1000, 9999, 10_000] {
                let candidate = numbered(&name, n);
                assert!(candidate.len() <= 255);
                assert!(candidate.contains(&format!(" ({n})")));
                assert!(!Path::new(&candidate).file_stem().unwrap().is_empty());
            }
        }
        assert_eq!(numbered("report.txt", 2), "report (2).txt");
    }

    #[test]
    fn only_allowlisted_formats_are_decoded() {
        let img = image::DynamicImage::ImageRgba8(image::ImageBuffer::from_pixel(
            8,
            6,
            image::Rgba([10, 200, 30, 255]),
        ));
        for f in DECODABLE {
            let mut buf = std::io::Cursor::new(Vec::new());
            match f {
                image::ImageFormat::Jpeg => img.to_rgb8().write_to(&mut buf, f),
                _ => img.write_to(&mut buf, f),
            }
            .unwrap();
            let d = decode(&buf.into_inner(), 1 << 20).unwrap();
            assert_eq!((d.width(), d.height()), (8, 6), "{f:?}");
        }
        // Recognized by magic, but never handed to a decoder.
        let mut tiff = b"II*\0\x08\0\0\0".to_vec();
        tiff.resize(64, 0);
        let mut bmp = b"BM".to_vec();
        bmp.resize(64, 0);
        for (bytes, name) in [(tiff, "Tiff"), (bmp, "Bmp")] {
            let e = decode(&bytes, 1 << 20).unwrap_err().to_string();
            assert!(e.contains(&format!("unsupported format {name}")), "{e}");
        }
        assert!(decode(b"not an image at all", 1 << 20).is_err());
    }

    #[test]
    fn decoding_is_bounded_by_the_budget() {
        // 16-bit RGBA: 8 bytes per pixel, plus the 8-bit copy.
        let img = image::DynamicImage::ImageRgba16(image::ImageBuffer::new(200, 100));
        let mut png = std::io::Cursor::new(Vec::new());
        img.write_to(&mut png, image::ImageFormat::Png).unwrap();
        let png = png.into_inner();
        assert!(decode(&png, 200 * 100 * 12).is_ok());
        assert!(decode(&png, 200 * 100 * 8).is_err());
    }

    #[test]
    fn mime_and_previews() {
        assert_eq!(detect_mime(b"\x89PNG\r\n\x1a\n....", "x"), "image/png");
        assert_eq!(detect_mime(b"hello", "x.bin"), "text/plain; charset=utf-8");
        assert_eq!(
            detect_mime(b"\x00\x01\x02", "x.docx"),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
        assert_eq!(
            detect_mime(b"\x00\x01\x02", "x"),
            "application/octet-stream"
        );
        assert_eq!(preview_dims(1280, 640), (640, 320));
        assert_eq!(preview_dims(100, 2000), (32, 640));
        assert_eq!(preview_dims(300, 200), (300, 200));
        // A 1000x500 PNG gets a 640x320 PNG preview and its own dimensions.
        let img = image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
            1000,
            500,
            image::Rgba([1, 2, 3, 255]),
        ));
        let png = encode(&img, image::ImageFormat::Png).unwrap();
        let (md, p) = preview_image(&png, "image/png").unwrap();
        assert_eq!(
            md,
            Metadata::Image {
                width: 1000,
                height: 500
            }
        );
        assert_eq!(
            p.metadata,
            Metadata::Image {
                width: 640,
                height: 320
            }
        );
        assert_eq!(p.mime_type, "image/png");
        let (w, h, px) = decode_for_display(&p.data).unwrap();
        assert_eq!((w, h, px.len()), (640, 320, 640 * 320 * 4));
        let (_, p) = preview_image(
            &encode(&img, image::ImageFormat::Jpeg).unwrap(),
            "image/jpeg",
        )
        .unwrap();
        assert_eq!(p.mime_type, "image/jpeg");
        assert!(decode_for_display(b"not an image").is_err());
    }
}
