//! The encrypted local store (PLAN.md "Local storage and password").
//!
//! File layout: `header || nonce(24) || XChaCha20-Poly1305(msgpack(state))`, where
//! `header = "RKBVAULT" || version(1) || m_cost_kib(u32 LE) || t_cost(u32 LE) || p(u32 LE) || salt(16)`
//! and `header || nonce` is the associated data. The key is Argon2id(password, salt) with the header's
//! parameters. Every save uses a fresh random nonce and is written atomically with mode 0600.
//! Key derivation is CPU-heavy: call `create`/`open`/`change_password` off the async runtime.
//!
//! One process at a time: an unlocked [`Vault`] holds an exclusive advisory lock on the sibling
//! file `<vault>.lock` (see [`VaultLock`]), so a second GUI or kbcli instance cannot overwrite
//! the state with a stale copy. The lock file itself is never removed.

use crate::crypto::random_bytes;
use crate::error::{Error, Result};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod keyring;
pub use keyring::{KeyVault, KeyVaultState, PasswordChange};

const MAGIC: &[u8; 8] = b"RKBVAULT";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 8 + 1 + 12 + 16;
const NONCE_LEN: usize = 24;
pub const MIN_PASSWORD_LEN: usize = 8;

/// Argon2id cost parameters, stored in the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 64 MiB, t=3, p=1.
    fn default() -> Self {
        KdfParams {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

/// Highest verified point of a sigchain (rollback detection).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTail {
    pub seqno: u64,
    /// Hex link id.
    pub hash: String,
}

/// A team link we are about to post (or posted without a definitive answer): until a
/// Merkle-anchored load of the team shows what became of it, nothing is sent to the team.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLink {
    pub seqno: u64,
    /// Hex link id.
    pub hash: String,
    /// Unix seconds when it was recorded.
    pub at: i64,
    /// Another link took its seqno: our change did not apply. Sends stay blocked until the
    /// user redoes the change or dismisses it.
    #[serde(default)]
    pub failed: bool,
    /// The exact `sig/multi` body (JSON) carrying the link, re-sent as is if it may never have
    /// reached the server (the same signed link: the server takes it at most once).
    #[serde(default)]
    pub payload: String,
    /// What the change does (`uv -> role`; `None` for a leave), to rebuild it on "Retry".
    #[serde(default)]
    pub intent: Option<BTreeMap<String, String>>,
    /// The link is a key rotation (`intent` is `None`).
    #[serde(default)]
    pub rotate: bool,
    /// Rebuilt attempts at the same seqno (after the original's re-send was refused): any of
    /// them, or the original, may be the one the chain holds.
    #[serde(default)]
    pub retries: Vec<RetryAttempt>,
}

/// A rebuilt attempt of a pending team link (same seqno and prev, fresh boxes and lease).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryAttempt {
    /// Hex link id.
    pub hash: String,
    pub payload: String,
}

impl PendingLink {
    /// Whether `hash` (hex) is one of our attempts at this seqno.
    pub fn is_ours(&self, hash: &str) -> bool {
        self.hash == hash || self.retries.iter().any(|r| r.hash == hash)
    }
}

/// Everything rustkeybase keeps in the vault. Received chat messages are stored only in the
/// encrypted message cache next to it; explicitly scheduled, unsent texts live here too.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultState {
    pub username: String,
    pub uid: String,
    /// The device we act as: the provisioned device's id, or the paper key's in paper-only mode.
    pub device_id: String,
    /// Paper-only mode (no `device`), or a provisioning that has not finished yet (`device` is
    /// pending). Removed once this computer's own device is provisioned.
    pub paper_phrase: SecretString,
    /// Paper devices created here whose phrases have not been confirmed saved. Only the
    /// device IDs are kept, including across an interrupted publication or display.
    pub unconfirmed_paper_keys: BTreeSet<String>,
    /// This computer's own device (F2 provisioning).
    pub device: Option<StoredDevice>,
    /// TOFU pins: uid -> eldest KID (hex).
    pub user_pins: BTreeMap<String, String>,
    /// TOFU pins: team id -> hash of the team's seqno-1 link (hex).
    pub team_pins: BTreeMap<String, String>,
    /// Chain id (`user:<uid>`, `team:<id>`, `hidden:<id>`) -> highest verified tail.
    pub tails: BTreeMap<String, ChainTail>,
    /// Team id -> our team link whose outcome is not known yet (see [`PendingLink`]).
    pub pending_links: BTreeMap<String, PendingLink>,
    /// Free-form last-seen hints (e.g. selected conversation).
    pub hints: BTreeMap<String, String>,
    /// What desktop notifications may reveal (they leave the vault boundary).
    pub notify: NotifyLevel,
    /// Settings → "Show profile pictures" turned off: no picture is looked up or fetched.
    pub hide_avatars: bool,
    /// The emoji most recently picked as reactions (short names), newest first.
    pub recent_emoji: Vec<String>,
    /// The newest verified Merkle root: later roots must link back to it (rollback protection).
    pub merkle: Option<crate::merkle::RootPin>,
    /// Ephemeral keys for exploding messages: our device EK secrets and the user/team EKs boxed
    /// for us, deleted on the official client's schedule.
    pub ephemeral: crate::ephemeral::EkVault,
    /// Results of remote proof checks by sig id (Go persists its proof cache too).
    pub proof_cache: BTreeMap<String, crate::identify::CachedProof>,
    /// A device revocation of ours recorded before posting and not yet settled by our
    /// Merkle-anchored chain: until it is, no keys are published (see `devices::Settled`).
    pub pending_revoke: Option<PendingRevoke>,
    /// Implicit team id -> its conflict info (`None`: not a conflicted copy). Only final
    /// answers are kept: conflicts, and teams without pending invites (Go's conflict cache).
    pub team_conflicts: BTreeMap<String, Option<crate::team::ConflictInfo>>,
    /// Team id -> Merkle and box audit state (S4).
    pub team_audits: BTreeMap<String, crate::client::TeamAudits>,
    /// The encrypted message cache's key and generation (`docs/protocol/cache.md`).
    pub cache: CacheState,
    /// Unsent scheduled texts, their per-account overdue policy, and body-free receipts.
    pub scheduled: crate::scheduled::ScheduledStore,
    /// Essential unsent user work; separate from the optional received-message cache.
    pub recovery: crate::recovery::Stored,
}

/// The message cache's secrets, kept in the vault: a password change needs no cache rewrite,
/// and the manifest generation here makes restored older cache files useless.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CacheState {
    /// Turned off in Settings (it is on by default).
    pub off: bool,
    /// The cache key (hex; empty: not made yet).
    pub key: SecretString,
    /// The generation of the newest committed manifest.
    pub generation: u64,
    /// The size cap set by the user (bytes; 0: the default, `msgcache::DEFAULT_CAP`).
    pub cap: u64,
}

impl CacheState {
    /// The size cap in force: the user's, if it is one they may set, else the default.
    pub fn cap(&self) -> u64 {
        if crate::msgcache::valid_cap(self.cap) {
            self.cap
        } else {
            crate::msgcache::DEFAULT_CAP
        }
    }
}

/// A device revocation about to be posted, or posted without a definitive answer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingRevoke {
    pub device_id: String,
    pub device_name: String,
    /// Hex KIDs being revoked.
    pub kids: Vec<String>,
    /// The seqno of our revoke link.
    pub seqno: u64,
    /// The downgrade lease it was posted under (empty: not posted yet).
    pub lease_id: String,
    /// Unix seconds when it was recorded.
    pub at: i64,
}

/// A device provisioned by this app: its secret keys live only here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredDevice {
    pub id: String,
    pub name: String,
    /// Hex Ed25519 seed of the device's signing key (its sibkey).
    pub sig_seed: SecretString,
    /// Hex Curve25519 secret of the device's encryption key (its subkey).
    pub dh_secret: SecretString,
    /// Generated and saved before posting, but not yet seen in our Merkle-anchored sigchain.
    pub pending: bool,
    /// Staged by a device-to-device login (kex2): how a pending device is settled without a
    /// paper key.
    pub kex2: Option<Kex2Staged>,
    /// The account's local key security (LKS) client half and its generation, as the device
    /// that signed this one in sent it (kex2 `ppsEncrypted`). Kept for approving new devices
    /// later (`docs/protocol/kex2.md` §6).
    pub lks: Option<StoredLks>,
    /// The login could not get the LKS client half (the paper key's copy could not be read, or
    /// the other device's did not open): the device works but cannot add devices.
    pub lks_fetch_failed: bool,
    /// Staged by a sign-up (`docs/protocol/signup.md` §2.2): what finishes the new account.
    pub signup: Option<SignupStaged>,
    /// Made by a sign-up, and the paper key step was neither confirmed ("I wrote it down") nor
    /// skipped: the app asks again (even after a restart).
    pub paper_prompt: bool,
}

#[cfg(test)]
mod device_migration_tests {
    use super::*;

    #[test]
    fn older_device_records_default_missing_key_storage_failure_state() {
        let old = serde_json::json!({"id":"device", "name":"old computer", "pending":false});
        let mut device: StoredDevice = serde_json::from_value(old).unwrap();
        assert!(!device.lks_fetch_failed);
        assert!(device.lks.is_none());
        device.lks_fetch_failed = true;
        let restored: StoredDevice = serde_json::from_value(serde_json::to_value(&device).unwrap()).unwrap();
        assert!(restored.lks_fetch_failed);
        assert_eq!(restored.id, "device");
    }
}

/// How far a sign-up got. Each step is recorded before it is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SignupStep {
    /// Nothing was sent: the account does not exist.
    #[default]
    Staged,
    /// `POST signup` was (or is being) sent: the account may exist.
    Joined,
    /// The account exists (with our password); our keys may have been sent.
    KeysSent,
    /// Our keys are on the Merkle-anchored chain; the LKS `device/update` may have been sent.
    LksSent,
}

/// A new account being made by this vault, until its device is on its sigchain and its local
/// key storage is posted. All secrets are wiped from the vault when it is finished.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SignupStaged {
    pub step: SignupStep,
    /// The password salt (16 bytes, hex) registered with the account.
    pub salt: String,
    /// The passphrase stream (128 bytes, hex) of the random password: it logs in again if the
    /// account was made but its keys were not posted. The password itself is not kept.
    pub stream: SecretString,
    /// The per-user key seed (generation 1, hex).
    pub puk_seed: SecretString,
    /// The LKS server half (32 bytes, hex) for `device/update`.
    pub lks_server_half: SecretString,
    /// The email given at sign-up (`kbcli` only), to send the same request again.
    pub email: Option<SecretString>,
    /// The passphrase generation the server reported (0 until known).
    pub ppgen: i64,
}

/// A device staged by a device-to-device login, until it is on our sigchain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kex2Staged {
    /// The seqno our sibkey link takes on the account's sigchain (the other device signed it).
    pub seqno: u64,
    /// When `key/multi` was about to be sent (Unix seconds); `None`: it never was.
    pub posted: Option<i64>,
}

/// The LKS client half (32 bytes, hex) of a passphrase generation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredLks {
    pub client_half: SecretString,
    pub generation: i64,
}

impl StoredDevice {
    pub fn new(id: &str, name: &str, keys: &crate::crypto::DeviceKeys) -> StoredDevice {
        StoredDevice {
            id: id.into(),
            name: name.into(),
            sig_seed: SecretString::new(hex::encode(keys.sig.seed().as_ref())),
            dh_secret: SecretString::new(hex::encode(keys.dh.secret().as_ref())),
            pending: true,
            kex2: None,
            lks: None,
            lks_fetch_failed: false,
            signup: None,
            paper_prompt: false,
        }
    }

    pub fn keys(&self) -> Result<crate::crypto::DeviceKeys> {
        let secret = |s: &SecretString| {
            let b = zeroize::Zeroizing::new(
                hex::decode(s.expose()).map_err(|_| Error::Vault("bad device key".into()))?,
            );
            crate::crypto::secret32(&b).ok_or_else(|| Error::Vault("bad device key".into()))
        };
        Ok(crate::crypto::DeviceKeys {
            sig: crate::crypto::SigningKey::from_seed(&*secret(&self.sig_seed)?),
            dh: crate::crypto::DhKey::from_secret(&*secret(&self.dh_secret)?),
        })
    }
}

/// Desktop notification privacy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotifyLevel {
    /// Sender, conversation and message text.
    Full,
    /// Sender and conversation only.
    #[default]
    SenderOnly,
    /// No notifications.
    Off,
}

/// A string wiped from memory on drop and redacted in `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: String) -> Self {
        SecretString(s)
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(..)")
    }
}

/// An unlocked vault: the derived key plus the header it belongs to, and the process lock.
pub struct Vault {
    path: PathBuf,
    header: [u8; HEADER_LEN],
    key: Zeroizing<[u8; 32]>,
    /// `None` once [`Vault::release`]d: no more writes.
    lock: Option<VaultLock>,
    #[cfg(test)]
    fail_next_directory_sync: std::sync::atomic::AtomicBool,
}

/// An exclusive advisory lock (`flock`) on `<vault>.lock`, held while the vault is unlocked.
/// Every [`VaultLock::acquire`] opens the lock file anew, so a second acquisition fails even in
/// this process: the lock is shared only by cloning the handle its owner holds (see
/// [`Vault::open_with`]). Released when the last clone drops.
#[derive(Clone)]
pub struct VaultLock(Arc<LockInner>);

struct LockInner {
    file: std::fs::File,
    lock_path: PathBuf,
    /// The vault file (canonical directory).
    vault_path: PathBuf,
    /// Identity (device, inode) of the vault file we last read or wrote under this lock.
    vault_id: Mutex<Option<FileId>>,
}

pub(crate) type FileId = (u64, u64);

/// A replacement was published. A failed directory sync does not undo that replacement.
pub(crate) struct WriteOutcome {
    id: Option<FileId>,
    pub(crate) durability: Result<()>,
}

#[cfg(unix)]
fn file_id(m: &std::fs::Metadata) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    Some((m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn file_id(_: &std::fs::Metadata) -> Option<FileId> {
    None
}

impl VaultLock {
    /// Take the lock of the vault at `path`, or fail at once with [`Error::VaultInUse`] (also
    /// when this process already holds it).
    pub fn acquire(path: &Path) -> Result<VaultLock> {
        ensure_dir(path)?;
        let name = path
            .file_name()
            .ok_or_else(|| Error::Vault("vault path has no file name".into()))?;
        let dir = std::fs::canonicalize(parent_dir(path))?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock_path = dir.join(lock_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let file = opts.open(&lock_path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(Error::VaultInUse),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        let l = VaultLock(Arc::new(LockInner {
            file,
            lock_path,
            vault_path: dir.join(name),
            vault_id: Mutex::new(None),
        }));
        l.check()?;
        Ok(l)
    }

    /// The lock file at the path is still the one we locked (not removed and replaced).
    fn check(&self) -> Result<()> {
        let ours = file_id(&self.0.file.metadata()?);
        let there = std::fs::metadata(&self.0.lock_path)
            .ok()
            .and_then(|m| file_id(&m));
        if ours.is_some() && there != ours {
            return Err(Error::Vault("the vault's lock file was replaced".into()));
        }
        Ok(())
    }

    /// Whether this lock is the one of the vault at `path`.
    fn covers(&self, path: &Path) -> bool {
        let canon = || {
            Some(
                std::fs::canonicalize(parent_dir(path))
                    .ok()?
                    .join(path.file_name()?),
            )
        };
        canon().as_deref() == Some(self.0.vault_path.as_path())
    }

    fn record(&self, id: Option<FileId>) {
        *self.0.vault_id.lock().unwrap_or_else(|e| e.into_inner()) = id;
    }

    /// Remove the vault file, still under this lock, and only if it is the file we last read
    /// or wrote under it (when we did): never another process's replacement. The lock file
    /// stays.
    pub fn delete_vault(&self) -> Result<()> {
        self.check()?;
        let path = &self.0.vault_path;
        let there = match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            r => file_id(&r?),
        };
        let ours = *self.0.vault_id.lock().unwrap_or_else(|e| e.into_inner());
        if ours.is_some() && there != ours {
            return Err(Error::Vault(
                "the vault file was replaced by another process; not deleting it".into(),
            ));
        }
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

/// `$XDG_DATA_HOME/rustkeybase/vault.bin` (or the platform equivalent).
pub fn default_path() -> Option<PathBuf> {
    Some(dirs::data_dir()?.join("rustkeybase").join("vault.bin"))
}

fn header(params: KdfParams, salt: &[u8; 16]) -> [u8; HEADER_LEN] {
    header_for(MAGIC, params, salt)
}

fn header_for(magic: &[u8; 8], params: KdfParams, salt: &[u8; 16]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..8].copy_from_slice(magic);
    h[8] = VERSION;
    h[9..13].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    h[13..17].copy_from_slice(&params.t_cost.to_le_bytes());
    h[17..21].copy_from_slice(&params.p_cost.to_le_bytes());
    h[21..].copy_from_slice(salt);
    h
}

fn parse_header(h: &[u8; HEADER_LEN]) -> Result<KdfParams> {
    parse_header_for(MAGIC, h)
}

fn parse_header_for(magic: &[u8; 8], h: &[u8; HEADER_LEN]) -> Result<KdfParams> {
    if &h[..8] != magic || h[8] != VERSION {
        return Err(Error::Vault(
            "not a rustkeybase vault (bad magic or version)".into(),
        ));
    }
    let u = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
    let p = KdfParams {
        m_cost_kib: u(9),
        t_cost: u(13),
        p_cost: u(17),
    };
    // Refuse absurd costs from a tampered header rather than allocating them.
    if p.m_cost_kib > 4 * 1024 * 1024 || p.t_cost > 64 || p.p_cost > 64 {
        return Err(Error::Vault("unreasonable KDF parameters in header".into()));
    }
    Ok(p)
}

fn derive_key(password: &str, params: KdfParams, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let p = argon2::Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| Error::Vault(format!("KDF params: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    // Caller-owned work area so the password-dependent memory is wiped afterwards.
    let mut blocks = Zeroizing::new(vec![argon2::Block::default(); p.block_count()]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p)
        .hash_password_into_with_memory(password.as_bytes(), salt, key.as_mut(), &mut blocks[..])
        .map_err(|e| Error::Vault(format!("KDF: {e}")))?;
    Ok(key)
}

fn check_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(Error::Vault(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

impl Vault {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Create a new vault at `path` (overwriting any existing one) and save `state` into it.
    pub fn create(path: &Path, password: &str, state: &VaultState) -> Result<Vault> {
        Self::create_with(path, password, state, KdfParams::default())
    }

    /// Create a first-run vault, refusing any existing filesystem entry under the vault lock.
    /// A stale setup window must never replace another window's account or device keys.
    pub fn create_new(path: &Path, password: &str, state: &VaultState) -> Result<Vault> {
        check_password(password)?;
        let lock = VaultLock::acquire(path)?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Err(Error::Vault(
                "a vault already exists; restart the app to unlock it instead".into(),
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Self::create_held(path, password, state, KdfParams::default(), lock)
    }

    pub fn create_with(
        path: &Path,
        password: &str,
        state: &VaultState,
        params: KdfParams,
    ) -> Result<Vault> {
        check_password(password)?;
        let lock = VaultLock::acquire(path)?;
        Self::create_held(path, password, state, params, lock)
    }

    fn create_held(
        path: &Path,
        password: &str,
        state: &VaultState,
        params: KdfParams,
        lock: VaultLock,
    ) -> Result<Vault> {
        let salt = random_bytes::<16>();
        let v = Vault {
            path: path.to_owned(),
            header: header(params, &salt),
            key: derive_key(password, params, &salt)?,
            lock: Some(lock),
            #[cfg(test)]
            fail_next_directory_sync: false.into(),
        };
        v.save(state)?;
        Ok(v)
    }

    /// Unlock the vault. A wrong password gives [`Error::VaultAuth`]; a vault another process
    /// holds gives [`Error::VaultInUse`].
    pub fn open(path: &Path, password: &str) -> Result<(Vault, VaultState)> {
        Self::open_with(path, password, None)
    }

    /// [`Vault::open`], sharing `held` (the lock its owner holds, e.g. to check the password
    /// or unlock again while unlocked) instead of taking the lock.
    pub fn open_with(
        path: &Path,
        password: &str,
        held: Option<VaultLock>,
    ) -> Result<(Vault, VaultState)> {
        let lock = match held {
            Some(l) if l.covers(path) => l,
            Some(_) => return Err(Error::Vault("lock of another vault".into())),
            None => VaultLock::acquire(path)?,
        };
        let mut f = std::fs::File::open(path)?;
        let id = file_id(&f.metadata()?);
        let mut data = Zeroizing::new(Vec::new());
        std::io::Read::read_to_end(&mut f, &mut data)?;
        if data.len() < HEADER_LEN + NONCE_LEN + 16 {
            return Err(Error::Vault("vault file truncated".into()));
        }
        let header: [u8; HEADER_LEN] = data[..HEADER_LEN].try_into().unwrap();
        let params = parse_header(&header)?;
        let v = Vault {
            path: path.to_owned(),
            header,
            key: derive_key(password, params, &header[21..])?,
            lock: Some(lock.clone()),
            #[cfg(test)]
            fail_next_directory_sync: false.into(),
        };
        let state = v.decrypt(&data)?;
        lock.record(id);
        Ok((v, state))
    }

    fn decrypt(&self, data: &[u8]) -> Result<VaultState> {
        decrypt_payload(&self.key, data)
    }

    /// Encrypt `state` with a fresh nonce and atomically replace the file.
    pub fn save(&self, state: &VaultState) -> Result<()> {
        self.save_outcome(state)?.durability
    }

    pub(crate) fn save_outcome(&self, state: &VaultState) -> Result<WriteOutcome> {
        self.write(&seal(&self.header, &self.key, state)?)
    }

    fn write(&self, data: &[u8]) -> Result<WriteOutcome> {
        let lock = self.held()?;
        let outcome = write_atomic_outcome(&self.path, data)?;
        #[cfg(test)]
        let outcome = {
            let mut outcome = outcome;
            if self.fail_next_directory_sync.swap(false, std::sync::atomic::Ordering::SeqCst) {
                outcome.durability = Err(std::io::Error::other("synthetic directory sync failure after rename").into());
            }
            outcome
        };
        lock.record(outcome.id);
        Ok(outcome)
    }

    #[cfg(test)]
    pub(crate) fn fail_directory_sync_once(&self) {
        self.fail_next_directory_sync.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Re-encrypt under a new password (and a new salt). Once the file is replaced, the
    /// unlocked key/header follow it even if the final directory sync reports an error.
    pub fn change_password(&mut self, new_password: &str, state: &VaultState) -> Result<()> {
        self.change_password_outcome(new_password, state)?.durability
    }

    pub(crate) fn change_password_outcome(&mut self, new_password: &str, state: &VaultState) -> Result<WriteOutcome> {
        check_password(new_password)?;
        self.held()?;
        let params = parse_header(&self.header)?;
        let salt = random_bytes::<16>();
        let key = derive_key(new_password, params, &salt)?;
        let header = header(params, &salt);
        let outcome = self.write(&seal(&header, &key, state)?)?;
        (self.key, self.header) = (key, header);
        Ok(outcome)
    }

    /// Give up the process lock (on lock or logout): no more writes through this handle.
    pub fn release(&mut self) {
        self.lock = None;
    }

    /// The process lock, to keep the vault held after this handle is dropped.
    pub fn lock_handle(&self) -> Option<VaultLock> {
        self.lock.clone()
    }

    fn held(&self) -> Result<&VaultLock> {
        self.lock
            .as_ref()
            .ok_or_else(|| Error::Vault("the vault is locked".into()))
    }

    /// "Log out" of a vault nobody holds: take its lock and remove the vault file (see
    /// [`VaultLock::delete_vault`] to delete one we hold).
    pub fn delete(path: &Path) -> Result<()> {
        VaultLock::acquire(path)?.delete_vault()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// `header || nonce || XChaCha20-Poly1305(msgpack(state))`, fresh nonce, `header || nonce` as AAD.
fn seal<T: Serialize>(header: &[u8; HEADER_LEN], key: &[u8; 32], state: &T) -> Result<Vec<u8>> {
    let plain =
        Zeroizing::new(rmp_serde::to_vec_named(state).map_err(|e| Error::Vault(e.to_string()))?);
    let nonce = random_bytes::<NONCE_LEN>();
    let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plain.len() + 16);
    out.extend_from_slice(header);
    out.extend_from_slice(&nonce);
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &plain,
                aad: &out,
            },
        )
        .map_err(|_| Error::Vault("encryption failed".into()))?;
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_payload<T: serde::de::DeserializeOwned>(key: &[u8; 32], data: &[u8]) -> Result<T> {
    let (aad, ct) = data.split_at(HEADER_LEN + NONCE_LEN);
    let nonce = &aad[HEADER_LEN..];
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(key.into())
            .decrypt(nonce.into(), Payload { msg: ct, aad })
            .map_err(|_| Error::VaultAuth)?,
    );
    rmp_serde::from_slice(&plain).map_err(|e| Error::Vault(format!("state decode: {e}")))
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Create the vault's directory (mode 0700) if it is missing.
fn ensure_dir(path: &Path) -> Result<()> {
    let dir = parent_dir(path);
    let new_dir = !dir.exists();
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if new_dir {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Write to a fresh temp file in the same directory (O_EXCL, mode 0600), fsync, rename over `path`,
/// fsync the dir. A unique temp name means concurrent saves never share a file, and a pre-existing
/// file (possibly with other permissions) is never reused. The temp file is removed on failure.
/// Returns the identity of the file written.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<Option<FileId>> {
    let outcome = write_atomic_outcome(path, data)?;
    outcome.durability?;
    Ok(outcome.id)
}

fn write_atomic_outcome(path: &Path, data: &[u8]) -> Result<WriteOutcome> {
    let dir = parent_dir(path);
    ensure_dir(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}.tmp", hex::encode(random_bytes::<8>())));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp)?;
    let id = f.metadata().ok().and_then(|m| file_id(&m));
    let written = f
        .write_all(data)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    drop(f);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    let durability = std::fs::File::open(dir).and_then(|directory| directory.sync_all()).map_err(Error::from);
    #[cfg(not(unix))]
    let durability = Ok(());
    Ok(WriteOutcome { id, durability })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    fn tmpdir() -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("kbcore-vault-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_published_save_with_a_sync_error_keeps_its_own_file_identity() {
        let directory = tmpdir();
        let path = directory.join("vault.bin");
        let vault = Vault::create_with(&path, "password1", &sample(), CHEAP).unwrap();
        vault.fail_directory_sync_once();
        let mut next = sample();
        next.username = "published_account".into();
        assert!(vault.save(&next).is_err());

        // A failed sync cannot make our own replacement look like an unrelated vault.
        vault.lock_handle().unwrap().delete_vault().unwrap();
        assert!(!path.exists());
        drop(vault);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_published_password_rewrite_keeps_the_new_header_after_a_sync_error() {
        let directory = tmpdir();
        let path = directory.join("vault.bin");
        let mut vault = Vault::create_with(&path, "password1", &sample(), CHEAP).unwrap();
        vault.fail_directory_sync_once();
        assert!(vault.change_password("password2", &sample()).is_err());
        let mut next = sample();
        next.username = "new_password_account".into();
        vault.save(&next).unwrap();
        let held = vault.lock_handle();
        assert!(matches!(Vault::open_with(&path, "password1", held.clone()), Err(Error::VaultAuth)));
        let (reopened, state) = Vault::open_with(&path, "password2", held).unwrap();
        assert_eq!(state, next);
        drop((reopened, vault));
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn sample() -> VaultState {
        let mut s = VaultState {
            username: "alice".into(),
            uid: "00112233445566778899aabbccddee19".into(),
            device_id: "aa".repeat(15) + "18",
            paper_phrase: SecretString::new("one two three".into()),
            ..Default::default()
        };
        s.user_pins.insert("u".into(), "0120ff".into());
        s.tails.insert(
            "user:u".into(),
            ChainTail {
                seqno: 7,
                hash: "ab".into(),
            },
        );
        s
    }

    #[cfg(unix)]
    #[test]
    fn first_run_creation_refuses_an_existing_dangling_symlink() {
        let dir = tmpdir();
        let path = dir.join("vault.bin");
        let target = dir.join("missing-target");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(Vault::create_new(&path, "new local password", &sample()).is_err());
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
        assert!(!target.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn roundtrip_fresh_nonce_and_auth() {
        let dir = tmpdir();
        let path = dir.join("vault.bin");
        assert!(Vault::create_with(&path, "short", &sample(), CHEAP).is_err());
        let v = Vault::create_with(&path, "correct horse", &sample(), CHEAP).unwrap();
        let first = std::fs::read(&path).unwrap();
        v.save(&sample()).unwrap();
        let second = std::fs::read(&path).unwrap();
        assert_eq!(first[..HEADER_LEN], second[..HEADER_LEN]);
        assert_ne!(
            first[HEADER_LEN..HEADER_LEN + NONCE_LEN],
            second[HEADER_LEN..HEADER_LEN + NONCE_LEN]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        drop(v);
        let (_, st) = Vault::open(&path, "correct horse").unwrap();
        assert_eq!(st, sample());
        assert!(matches!(
            Vault::open(&path, "wrong horse!"),
            Err(Error::VaultAuth)
        ));

        // Tampering with the header (AAD) or ciphertext fails authentication.
        for idx in [12, HEADER_LEN + 3, second.len() - 1] {
            let mut bad = second.clone();
            bad[idx] ^= 1;
            std::fs::write(&path, &bad).unwrap();
            assert!(
                Vault::open(&path, "correct horse").is_err(),
                "tamper at {idx}"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn change_password_and_delete() {
        let dir = tmpdir();
        let path = dir.join("v.bin");
        let mut v = Vault::create_with(&path, "password1", &sample(), CHEAP).unwrap();
        v.change_password("password2", &sample()).unwrap();
        let held = || v.lock_handle();
        assert!(matches!(
            Vault::open_with(&path, "password1", held()),
            Err(Error::VaultAuth)
        ));
        assert_eq!(
            Vault::open_with(&path, "password2", held()).unwrap().1,
            sample()
        );
        // A failed write leaves the old password (key and header) in effect.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m));
            perm(0o500).unwrap();
            let failed = v.change_password("password3", &sample());
            perm(0o700).unwrap();
            if failed.is_err() {
                v.save(&sample()).unwrap();
                let held = v.lock_handle();
                assert_eq!(
                    Vault::open_with(&path, "password2", held).unwrap().1,
                    sample()
                );
            } // else: running as root, permissions are not enforced
        }
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let mut names = names;
        names.sort();
        assert_eq!(
            names,
            vec![
                std::ffi::OsString::from("v.bin"),
                std::ffi::OsString::from("v.bin.lock")
            ],
            "no temp files left"
        );
        drop(v);
        Vault::delete(&path).unwrap();
        assert!(!Vault::exists(&path));
        Vault::delete(&path).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn one_process_at_a_time() {
        let dir = tmpdir();
        let path = dir.join("v.bin");
        let lock_path = dir.join("v.bin.lock");
        // Another process's lock (a separate open file description, as flock sees it).
        let other = || std::fs::File::open(&lock_path).unwrap();
        let mut v = Vault::create_with(&path, "password1", &sample(), CHEAP).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&lock_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(other().try_lock().is_err(), "held while unlocked");
        // Not even this process may take it again: only its holder shares it, explicitly.
        assert!(matches!(
            Vault::open(&path, "password1"),
            Err(Error::VaultInUse)
        ));
        let (v2, _) = Vault::open_with(&path, "password1", v.lock_handle()).unwrap();
        drop(v2);
        assert!(
            other().try_lock().is_err(),
            "still held by the first handle"
        );
        v.release();
        assert!(v.save(&sample()).is_err(), "no writes after release");
        let f = other();
        f.try_lock().unwrap();
        // Held elsewhere: open, create and delete refuse at once.
        for r in [
            Vault::open(&path, "password1").map(drop),
            Vault::create_with(&path, "password1", &sample(), CHEAP).map(drop),
            Vault::delete(&path),
        ] {
            assert!(matches!(r, Err(Error::VaultInUse)), "{r:?}");
        }
        assert!(Vault::exists(&path));
        drop(f);
        // A held vault replaced behind our back (by a process ignoring the lock) is not
        // deleted; our own is, under the lock we hold.
        let (v, _) = Vault::open(&path, "password1").unwrap();
        let lock = v.lock_handle().unwrap();
        drop(v);
        std::fs::copy(&path, dir.join("x")).unwrap();
        std::fs::rename(dir.join("x"), &path).unwrap();
        assert!(lock.delete_vault().is_err());
        assert!(Vault::exists(&path));
        drop(lock);
        let (v, _) = Vault::open(&path, "password1").unwrap();
        v.lock_handle().unwrap().delete_vault().unwrap();
        assert!(!Vault::exists(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
