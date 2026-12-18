//! A password-protected keyring for independent local account vaults.
//!
//! The authenticated magic differs from an account vault. In particular, an account's
//! permissive, backward-compatible `VaultState` decoder must never interpret this file as
//! an empty account and overwrite it. The payload also has its own strict schema/version.

use super::*;
use std::io::Read;

const KEYRING_MAGIC: &[u8; 8] = b"RKBKEYRG";
const KEYRING_SCHEMA: u8 = 1;
const MAX_FILE: u64 = 64 * 1024;

/// Both outcomes mean the new password is active. The second reports a directory fsync
/// failure after the new encrypted file was already atomically published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordChange { Changed, ChangedDurabilityWarning }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyVaultState {
    pub version: u8,
    pub keys: BTreeMap<String, SecretString>,
}

impl Default for KeyVaultState {
    fn default() -> Self { Self { version: KEYRING_SCHEMA, keys: BTreeMap::new() } }
}

impl KeyVaultState {
    fn validate(&self) -> Result<()> {
        if self.version != KEYRING_SCHEMA {
            return Err(Error::Vault("unsupported app keyring schema".into()));
        }
        Ok(())
    }
}

/// An unlocked app keyring. It owns the same exclusive process lock and zeroizing
/// encryption key as an account [`Vault`], without exposing any account-vault operations.
pub struct KeyVault {
    vault: Vault,
    directory: PathBuf,
    directory_id: Option<FileId>,
    #[cfg(test)]
    fail_next_directory_sync: std::sync::atomic::AtomicBool,
}

struct Opened {
    header: [u8; HEADER_LEN],
    key: Zeroizing<[u8; 32]>,
    state: KeyVaultState,
    id: Option<FileId>,
}

impl std::fmt::Debug for KeyVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("KeyVault(..)") }
}

fn regular_file(path: &Path) -> Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(Error::Vault("an app keyring path is not a regular file".into()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
                    return Err(Error::Vault("app keyring files must be private and not hard-linked".into()));
                }
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn directory_meta(path: &Path) -> Result<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(Error::Vault("the app keyring directory is not a regular directory".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Vault("the app keyring directory must be private".into()));
        }
    }
    Ok(meta)
}

fn prepare(path: &Path) -> Result<(PathBuf, Option<FileId>, VaultLock)> {
    let parent = parent_dir(path);
    match std::fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(parent)?;
        }
        Err(e) => return Err(e.into()),
    }
    let id = file_id(&directory_meta(parent)?);
    let directory = std::fs::canonicalize(parent)?;
    let name = path.file_name().ok_or_else(|| Error::Vault("app keyring path has no file name".into()))?;
    let mut lock_name = name.to_os_string();
    lock_name.push(".lock");
    regular_file(&directory.join(lock_name))?;
    regular_file(path)?;
    let lock = VaultLock::acquire(path)?;
    // Validate the opened handle against the actual non-symlink lock file, before any write.
    let actual = regular_file(&lock.0.lock_path)?.ok_or_else(|| Error::Vault("the app keyring lock was removed".into()))?;
    if file_id(&actual) != file_id(&lock.0.file.metadata()?) || file_id(&directory_meta(&directory)?) != id {
        return Err(Error::Vault("the app keyring directory or lock changed while opening it".into()));
    }
    Ok((directory, id, lock))
}

impl KeyVault {
    /// Presence is fallible: a symlink, directory or unreadable entry is never treated as
    /// first run. This does not create or alter any files.
    pub fn exists(path: &Path) -> Result<bool> { Ok(regular_file(path)?.is_some()) }

    pub fn create_new(path: &Path, password: &str, state: &KeyVaultState) -> Result<Self> {
        Self::create_new_with(path, password, state, KdfParams::default())
    }

    /// Explicit KDF parameters, primarily for bounded synthetic tests. Production callers
    /// should use [`Self::create_new`]. Existing filesystem entries are always refused.
    pub fn create_new_with(path: &Path, password: &str, state: &KeyVaultState, params: KdfParams) -> Result<Self> {
        check_password(password)?;
        state.validate()?;
        let (directory, directory_id, lock) = prepare(path)?;
        if regular_file(path)?.is_some() {
            return Err(Error::Vault("an app keyring already exists; unlock it instead".into()));
        }
        let salt = random_bytes::<16>();
        let result = Self { vault: Vault {
            path: directory.join(path.file_name().unwrap()),
            header: header_for(KEYRING_MAGIC, params, &salt),
            key: derive_key(password, params, &salt)?,
            lock: Some(lock),
            #[cfg(test)] fail_next_directory_sync: false.into(),
        }, directory, directory_id, #[cfg(test)] fail_next_directory_sync: false.into() };
        result.save(state)?;
        Ok(result)
    }

    pub fn open(path: &Path, password: &str) -> Result<(Self, KeyVaultState)> {
        let (directory, directory_id, lock) = prepare(path)?;
        let canonical_path = directory.join(path.file_name().unwrap());
        let Opened { header, key, state, id } = Self::read(&canonical_path, password)?;
        lock.record(id);
        let result = Self { vault: Vault { path: canonical_path, header, key, lock: Some(lock),
            #[cfg(test)] fail_next_directory_sync: false.into() }, directory, directory_id,
            #[cfg(test)] fail_next_directory_sync: false.into() };
        result.check()?;
        Ok((result, state))
    }

    fn read(path: &Path, password: &str) -> Result<Opened> {
        let meta = regular_file(path)?.ok_or_else(|| Error::Vault("the app keyring is missing".into()))?;
        if meta.len() > MAX_FILE { return Err(Error::Vault("the app keyring is too large".into())); }
        let file = std::fs::File::open(path)?;
        let id = file_id(&file.metadata()?);
        if id != file_id(&meta) { return Err(Error::Vault("the app keyring changed while opening it".into())); }
        let mut data = Zeroizing::new(Vec::new());
        file.take(MAX_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FILE { return Err(Error::Vault("the app keyring is too large".into())); }
        if data.len() < HEADER_LEN + NONCE_LEN + 16 { return Err(Error::Vault("the app keyring is truncated".into())); }
        let header: [u8; HEADER_LEN] = data[..HEADER_LEN].try_into().unwrap();
        let params = parse_header_for(KEYRING_MAGIC, &header)?;
        // A small local keyring never needs multi-gigabyte allocations from an untrusted header.
        if params.m_cost_kib > 256 * 1024 || params.t_cost > 10 || params.p_cost > 8 {
            return Err(Error::Vault("unreasonable app keyring KDF parameters".into()));
        }
        let key = derive_key(password, params, &header[21..])?;
        let state: KeyVaultState = decrypt_payload(&key, &data)?;
        state.validate()?;
        Ok(Opened { header, key, state, id })
    }

    fn check(&self) -> Result<()> {
        if file_id(&directory_meta(&self.directory)?) != self.directory_id {
            return Err(Error::Vault("the app keyring directory was replaced".into()));
        }
        let lock = self.vault.held()?;
        lock.check()?;
        let actual = regular_file(&lock.0.lock_path)?.ok_or_else(|| Error::Vault("the app keyring lock was removed".into()))?;
        if file_id(&actual) != file_id(&lock.0.file.metadata()?) {
            return Err(Error::Vault("the app keyring lock was replaced".into()));
        }
        let actual = regular_file(&self.vault.path)?.and_then(|meta| file_id(&meta));
        let expected = *lock.0.vault_id.lock().unwrap_or_else(|e| e.into_inner());
        if expected.is_some() && actual != expected {
            return Err(Error::Vault("the app keyring was replaced or removed".into()));
        }
        Ok(())
    }

    fn write(&self, data: &[u8]) -> Result<()> {
        self.check()?;
        if data.len() as u64 > MAX_FILE { return Err(Error::Vault("the app keyring is too large".into())); }
        let lock = self.vault.held()?;
        let written = write_atomic(&self.vault.path, data);
        #[cfg(test)]
        let written = written.and_then(|id| {
            if self.fail_next_directory_sync.swap(false, std::sync::atomic::Ordering::Relaxed) {
                Err(std::io::Error::other("synthetic directory sync failure after rename").into())
            } else { Ok(id) }
        });
        match written {
            Ok(id) => { lock.record(id); Ok(()) }
            Err(error) => {
                // rename can commit before directory fsync fails. Keep the identity in sync
                // with our own committed write; callers still receive the durability error.
                if self.committed(data) { lock.record(regular_file(&self.vault.path)?.and_then(|m| file_id(&m))); }
                Err(error)
            }
        }
    }

    fn committed(&self, data: &[u8]) -> bool {
        let read = || -> Result<Vec<u8>> {
            let meta = regular_file(&self.vault.path)?.ok_or_else(|| Error::Vault("the app keyring is missing".into()))?;
            if meta.len() != data.len() as u64 { return Err(Error::Vault("the app keyring was replaced".into())); }
            let file = std::fs::File::open(&self.vault.path)?;
            if file_id(&file.metadata()?) != file_id(&meta) { return Err(Error::Vault("the app keyring was replaced".into())); }
            let mut actual = Vec::new();
            file.take(MAX_FILE + 1).read_to_end(&mut actual)?;
            Ok(actual)
        };
        read().is_ok_and(|actual| actual == data)
    }

    pub fn save(&self, state: &KeyVaultState) -> Result<()> {
        state.validate()?;
        self.write(&seal(&self.vault.header, &self.vault.key, state)?)
    }

    /// Verify without retaining the password or taking a second exclusive lock.
    pub fn verify_password(&self, password: &str) -> Result<()> {
        self.check()?;
        let Opened { id, .. } = Self::read(&self.vault.path, password)?;
        if id != *self.vault.held()?.0.vault_id.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(Error::Vault("the app keyring changed while verifying the password".into()));
        }
        self.check()
    }

    /// Atomically rewrap only the app keyring. Account vaults and cache keys stay unchanged.
    /// A rejected current password makes no filesystem changes.
    pub fn change_password_checked(&mut self, current: &str, new: &str, state: &KeyVaultState) -> Result<PasswordChange> {
        check_password(new)?;
        state.validate()?;
        self.verify_password(current)?;
        let params = parse_header_for(KEYRING_MAGIC, &self.vault.header)?;
        let salt = random_bytes::<16>();
        let key = derive_key(new, params, &salt)?;
        let header = header_for(KEYRING_MAGIC, params, &salt);
        let data = seal(&header, &key, state)?;
        let result = self.write(&data);
        if result.is_ok() || self.committed(&data) {
            // Even if directory fsync failed after rename, never retain a key/header that
            // disagrees with the file we just published.
            (self.vault.key, self.vault.header) = (key, header);
            return Ok(if result.is_ok() { PasswordChange::Changed } else { PasswordChange::ChangedDurabilityWarning });
        }
        result.map(|()| PasswordChange::Changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: KdfParams = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("kbcore-keyring-{}-{}", std::process::id(), hex::encode(random_bytes::<8>()))))
        }
        fn path(&self) -> PathBuf { self.0.join("app.vault") }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

    fn sample() -> KeyVaultState {
        KeyVaultState { version: 1, keys: BTreeMap::from([
            ("0123456789abcdef0123456789abcdef".into(), SecretString::new("ab".repeat(32))),
            ("fedcba9876543210fedcba9876543210".into(), SecretString::new("cd".repeat(32))),
        ]) }
    }

    #[test]
    fn encrypted_roundtrip_is_private_redacted_exclusive_and_has_fresh_nonces() {
        let temp = Temp::new();
        assert!(!KeyVault::exists(&temp.path()).unwrap());
        let keyring = KeyVault::create_new_with(&temp.path(), "test password", &sample(), CHEAP).unwrap();
        assert!(KeyVault::exists(&temp.path()).unwrap());
        let first = std::fs::read(temp.path()).unwrap();
        keyring.save(&sample()).unwrap();
        let next = std::fs::read(temp.path()).unwrap();
        assert_eq!(&first[..HEADER_LEN], &next[..HEADER_LEN]);
        assert_ne!(&first[HEADER_LEN..HEADER_LEN + NONCE_LEN], &next[HEADER_LEN..HEADER_LEN + NONCE_LEN]);
        for secret in ["test password", &"ab".repeat(32), &"cd".repeat(32)] {
            assert!(!next.windows(secret.len()).any(|window| window == secret.as_bytes()));
            assert!(!format!("{keyring:?} {:?}", sample()).contains(secret));
        }
        assert!(matches!(KeyVault::open(&temp.path(), "test password"), Err(Error::VaultInUse)));
        assert!(KeyVault::create_new_with(&temp.path(), "another password", &sample(), CHEAP).is_err());
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            for path in [temp.path(), temp.0.join("app.vault.lock")] {
                assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
            }
            assert_eq!(std::fs::metadata(&temp.0).unwrap().permissions().mode() & 0o777, 0o700);
        }
        drop(keyring);
        assert!(matches!(KeyVault::open(&temp.path(), "wrong password"), Err(Error::VaultAuth)));
        assert_eq!(std::fs::read(temp.path()).unwrap(), next);
        let (keyring, restored) = KeyVault::open(&temp.path(), "test password").unwrap();
        assert_eq!(restored, sample());
        drop(keyring);
        assert!(KeyVault::create_new_with(&temp.path(), "another password", &sample(), CHEAP).is_err());
        assert_eq!(std::fs::read(temp.path()).unwrap(), next);
    }

    #[test]
    fn authenticated_domains_prevent_account_keyring_confusion_in_both_directions() {
        let temp = Temp::new();
        let keyring = KeyVault::create_new_with(&temp.path(), "test password", &sample(), CHEAP).unwrap();
        drop(keyring);
        assert!(Vault::open(&temp.path(), "test password").is_err());
        assert_eq!(KeyVault::open(&temp.path(), "test password").unwrap().1, sample());
        let account_path = temp.0.join("account.vault");
        let account = VaultState { username: "synthetic-alice".into(), ..Default::default() };
        drop(Vault::create_with(&account_path, "test password", &account, CHEAP).unwrap());
        assert!(KeyVault::open(&account_path, "test password").is_err());
        assert_eq!(Vault::open(&account_path, "test password").unwrap().1, account);
    }

    #[test]
    fn password_change_rewraps_only_after_current_password_verifies() {
        let temp = Temp::new();
        let mut keyring = KeyVault::create_new_with(&temp.path(), "old password", &sample(), CHEAP).unwrap();
        let before = std::fs::read(temp.path()).unwrap();
        assert!(matches!(keyring.change_password_checked("wrong password", "new password", &sample()), Err(Error::VaultAuth)));
        assert_eq!(std::fs::read(temp.path()).unwrap(), before);
        assert!(keyring.change_password_checked("old password", "short", &sample()).is_err());
        assert_eq!(std::fs::read(temp.path()).unwrap(), before);
        assert_eq!(keyring.change_password_checked("old password", "new password", &sample()).unwrap(), PasswordChange::Changed);
        assert!(matches!(keyring.verify_password("old password"), Err(Error::VaultAuth)));
        keyring.verify_password("new password").unwrap();
        keyring.save(&sample()).unwrap();
        drop(keyring);
        assert!(KeyVault::open(&temp.path(), "old password").is_err());
        assert_eq!(KeyVault::open(&temp.path(), "new password").unwrap().1, sample());
    }

    #[test]
    fn sync_failure_after_atomic_password_publish_reports_new_password_is_active() {
        let temp = Temp::new();
        let mut keyring = KeyVault::create_new_with(&temp.path(), "old password", &sample(), CHEAP).unwrap();
        keyring.fail_next_directory_sync.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(keyring.change_password_checked("old password", "new password", &sample()).unwrap(), PasswordChange::ChangedDurabilityWarning);
        keyring.verify_password("new password").unwrap();
        assert!(matches!(keyring.verify_password("old password"), Err(Error::VaultAuth)));
        keyring.save(&sample()).unwrap();
        drop(keyring);
        assert_eq!(KeyVault::open(&temp.path(), "new password").unwrap().1, sample());
    }

    #[test]
    fn strict_schema_and_bounded_reads_never_reset_a_damaged_keyring() {
        let temp = Temp::new();
        let keyring = KeyVault::create_new_with(&temp.path(), "test password", &sample(), CHEAP).unwrap();
        let before = std::fs::read(temp.path()).unwrap();
        let wrong_version = KeyVaultState { version: 2, ..sample() };
        assert!(keyring.save(&wrong_version).is_err());
        assert_eq!(std::fs::read(temp.path()).unwrap(), before);
        for value in [serde_json::json!({"keys": {}}), serde_json::json!({"version":1,"keys":{},"username":"ignored?"})] {
            assert!(serde_json::from_value::<KeyVaultState>(value).is_err());
        }
        drop(keyring);
        let oversized = vec![0; MAX_FILE as usize + 1];
        std::fs::write(temp.path(), &oversized).unwrap();
        assert!(KeyVault::open(&temp.path(), "test password").is_err());
        assert!(KeyVault::create_new_with(&temp.path(), "test password", &sample(), CHEAP).is_err());
        assert_eq!(std::fs::read(temp.path()).unwrap(), oversized);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_hardlinks_and_unsafe_permissions_are_refused_without_touching_targets() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
        let victim = Temp::new();
        let victim_vault = KeyVault::create_new_with(&victim.path(), "victim password", &sample(), CHEAP).unwrap();
        drop(victim_vault);
        let before = std::fs::read(victim.path()).unwrap();
        for name in ["app.vault", "app.vault.lock"] {
            let temp = Temp::new();
            std::fs::DirBuilder::new().mode(0o700).create(&temp.0).unwrap();
            symlink(victim.path(), temp.0.join(name)).unwrap();
            assert!(KeyVault::create_new_with(&temp.path(), "test password", &sample(), CHEAP).is_err());
            assert!(KeyVault::open(&temp.path(), "test password").is_err());
            assert_eq!(std::fs::read(victim.path()).unwrap(), before);
        }
        let temp = Temp::new();
        std::fs::DirBuilder::new().mode(0o700).create(&temp.0).unwrap();
        std::fs::hard_link(victim.path(), temp.path()).unwrap();
        assert!(KeyVault::open(&temp.path(), "victim password").is_err());
        std::fs::remove_file(temp.path()).unwrap();
        std::fs::set_permissions(victim.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(KeyVault::open(&victim.path(), "victim password").is_err());
        assert_eq!(std::fs::read(victim.path()).unwrap(), before);
    }

    #[test]
    fn replacing_master_or_lock_file_prevents_further_writes() {
        for replace_lock in [false, true] {
            let temp = Temp::new();
            let mut keyring = KeyVault::create_new_with(&temp.path(), "old password", &sample(), CHEAP).unwrap();
            let path = if replace_lock { temp.0.join("app.vault.lock") } else { temp.path() };
            let replacement = temp.0.join("replacement");
            std::fs::copy(&path, &replacement).unwrap();
            std::fs::rename(replacement, &path).unwrap();
            let before = std::fs::read(temp.path()).unwrap();
            assert!(keyring.save(&KeyVaultState::default()).is_err());
            assert!(keyring.change_password_checked("old password", "new password", &sample()).is_err());
            assert_eq!(std::fs::read(temp.path()).unwrap(), before);
        }
    }
}
