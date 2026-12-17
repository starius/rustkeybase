//! Account slots, outside the encrypted vaults. This small registry keeps only random
//! directory identifiers, the last selected slot, and usernames learned after login. It
//! contains no credentials, message content, notification settings or privacy choices.
//!
//! Each slot owns `accounts/<random id>/vault.bin` and its sibling `vault.bin.cache`.
//! Removing a registry entry never deletes files: credential retirement is the account's
//! own client's responsibility. The process lock prevents two GUI processes from replacing
//! each other's registry. No legacy single-vault location is imported.

use std::collections::HashSet;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const HEADER: &str = "rustkeybase-accounts-v1";
const REGISTRY: &str = "accounts.index";
const LOCK: &str = "accounts.index.lock";
const RETIRING: &str = "retiring";
const RETIRING_CONTENT: &[u8] = b"rustkeybase-retiring-v1\n";
const MAX_FILE: u64 = 64 * 1024;
pub const MAX_ACCOUNTS: usize = 32;

/// A local slot identity. Usernames are never used as directory names or callback keys.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId([u8; 16]);

impl AccountId {
    pub fn parse(text: &str) -> io::Result<Self> {
        if text.len() != 32 {
            return Err(invalid("Invalid account slot identifier."));
        }
        let mut bytes = [0; 16];
        let digit = |b| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        for (pair, byte) in text.as_bytes().as_chunks::<2>().0.iter().zip(&mut bytes) {
            *byte = digit(pair[0]).zip(digit(pair[1]))
                .map(|(a, b)| a * 16 + b)
                .ok_or_else(|| invalid("Invalid account slot identifier."))?;
        }
        Ok(Self(bytes))
    }

    fn random() -> io::Result<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| io::Error::other("Account slot randomness failed."))?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 { write!(f, "{byte:02x}")?; }
        Ok(())
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRecord {
    pub id: AccountId,
    /// Display metadata only: populated from the verified signed-in account.
    pub username: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPaths {
    pub directory: PathBuf,
    pub vault: PathBuf,
    pub cache: PathBuf,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Registry {
    entries: Vec<AccountRecord>,
    active: Option<AccountId>,
}

fn invalid(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

fn username(name: &str) -> io::Result<String> {
    let name = name.to_ascii_lowercase();
    if !(2..=16).contains(&name.len())
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !name.as_bytes()[0].is_ascii_alphanumeric()
    {
        return Err(invalid("Invalid account username."));
    }
    Ok(name)
}

impl Registry {
    fn parse(text: &str) -> io::Result<Self> {
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) { return Err(invalid("Unsupported account registry.")); }
        let active = lines.next().and_then(|line| line.strip_prefix("active\t"))
            .ok_or_else(|| invalid("Invalid account registry selection."))?;
        let active = if active == "-" { None } else { Some(AccountId::parse(active)?) };
        let mut out = Self { active, entries: Vec::new() };
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for line in lines {
            if out.entries.len() >= MAX_ACCOUNTS { return Err(invalid("Too many account slots.")); }
            let (id, name) = line.split_once('\t').ok_or_else(|| invalid("Invalid account registry entry."))?;
            let id = AccountId::parse(id)?;
            let name = if name == "-" { None } else { Some(username(name)?) };
            if !ids.insert(id) || name.as_ref().is_some_and(|n| !names.insert(n.clone())) {
                return Err(invalid("Duplicate account registry entry."));
            }
            out.entries.push(AccountRecord { id, username: name });
        }
        if active.is_some_and(|id| !ids.contains(&id)) || (active.is_none() && !out.entries.is_empty()) {
            return Err(invalid("The selected account slot is missing."));
        }
        Ok(out)
    }

    fn render(&self) -> String {
        let mut text = format!("{HEADER}\nactive\t{}\n", self.active.map_or_else(|| "-".into(), |id| id.to_string()));
        for entry in &self.entries {
            text.push_str(&format!("{}\t{}\n", entry.id, entry.username.as_deref().unwrap_or("-")));
        }
        text
    }
}

#[cfg(unix)]
fn identity(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

fn private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) => return Err(invalid("An account storage directory is not a regular directory.")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(invalid("An account storage directory is not a regular directory."));
            }
        }
        Err(e) => return Err(e),
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

fn regular_file(path: &Path) -> io::Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => Ok(Some(meta)),
        Ok(_) => Err(invalid("An account storage file is not a regular file.")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

struct Disk {
    root: PathBuf,
    /// Held for the store's whole lifetime, independent of individual vault locks.
    lock: File,
    root_identity: (u64, u64),
}

impl Disk {
    fn open(root: PathBuf) -> io::Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        private_dir(&root)?;
        let root = std::fs::canonicalize(root)?;
        let root_identity = identity(&std::fs::symlink_metadata(&root)?);
        let path = root.join(LOCK);
        regular_file(&path)?;
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&path)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(io::Error::new(io::ErrorKind::WouldBlock,
                "Another rustkeybase instance is using the account registry.")),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
        let disk = Self { root, lock, root_identity };
        disk.check()?;
        disk.lock.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        private_dir(&disk.root.join("accounts"))?;
        Ok(disk)
    }

    fn check(&self) -> io::Result<()> {
        let root = std::fs::symlink_metadata(&self.root)?;
        if root.file_type().is_symlink() || !root.is_dir() || identity(&root) != self.root_identity {
            return Err(invalid("The account storage directory was replaced."));
        }
        let lock = regular_file(&self.root.join(LOCK))?
            .ok_or_else(|| invalid("The account registry lock was removed."))?;
        if identity(&lock) != identity(&self.lock.metadata()?) {
            return Err(invalid("The account registry lock was replaced."));
        }
        Ok(())
    }

    fn load(&self) -> io::Result<Registry> {
        self.check()?;
        let path = self.root.join(REGISTRY);
        let Some(meta) = regular_file(&path)? else { return Ok(Registry::default()) };
        if meta.len() > MAX_FILE { return Err(invalid("The account registry is too large.")); }
        let file = File::open(&path)?;
        if identity(&file.metadata()?) != identity(&meta) {
            return Err(invalid("The account registry changed while opening it."));
        }
        let mut text = String::new();
        file.take(MAX_FILE + 1).read_to_string(&mut text)?;
        if text.len() as u64 > MAX_FILE { return Err(invalid("The account registry is too large.")); }
        Registry::parse(&text)
    }

    fn save(&self, registry: &Registry) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        self.check()?;
        regular_file(&self.root.join(REGISTRY))?;
        let (temporary, mut file) = loop {
            let id = AccountId::random()?;
            let path = self.root.join(format!(".{REGISTRY}.{id}.tmp"));
            match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
                Ok(file) => break (path, file),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        let result = (|| {
            file.write_all(registry.render().as_bytes())?;
            file.sync_all()?;
            self.check()?;
            std::fs::rename(&temporary, self.root.join(REGISTRY))?;
            File::open(&self.root)?.sync_all()
        })();
        if result.is_err() { let _ = std::fs::remove_file(temporary); }
        result
    }

    fn paths(&self, id: AccountId) -> io::Result<AccountPaths> {
        self.check()?;
        let directory = self.root.join("accounts").join(id.to_string());
        private_dir(&self.root.join("accounts"))?;
        let paths = AccountPaths {
            vault: directory.join("vault.bin"),
            cache: directory.join("vault.bin.cache"),
            directory,
        };
        private_dir(&paths.directory)?;
        regular_file(&paths.vault)?;
        match std::fs::symlink_metadata(&paths.cache) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            Ok(_) => return Err(invalid("An account message cache is not a regular directory.")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(paths)
    }

    fn retiring(&self, id: AccountId) -> io::Result<bool> {
        let path = self.paths(id)?.directory.join(RETIRING);
        let Some(meta) = regular_file(&path)? else { return Ok(false) };
        if meta.len() != RETIRING_CONTENT.len() as u64 { return Err(invalid("Invalid account retirement marker.")) }
        let file = File::open(&path)?;
        if identity(&file.metadata()?) != identity(&meta) { return Err(invalid("The account retirement marker changed while opening it.")) }
        let mut content = Vec::new();
        file.take(RETIRING_CONTENT.len() as u64 + 1).read_to_end(&mut content)?;
        if content != RETIRING_CONTENT { return Err(invalid("Invalid account retirement marker.")) }
        Ok(true)
    }

    fn begin_retirement(&self, id: AccountId) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let directory = self.paths(id)?.directory;
        let path = directory.join(RETIRING);
        if !self.retiring(id)? {
            let (temporary, mut file) = loop {
                let path = directory.join(format!(".{RETIRING}.{}.tmp", AccountId::random()?));
                match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
                    Ok(file) => break (path, file),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error),
                }
            };
            let result = (|| {
                file.write_all(RETIRING_CONTENT)?;
                file.sync_all()?;
                self.paths(id)?;
                // Publish a complete marker without overwriting an existing path. A
                // failed write leaves no partial marker that would prevent a retry.
                std::fs::hard_link(&temporary, &path)
            })();
            let removed = std::fs::remove_file(temporary);
            result?;
            removed?;
        }
        // An earlier attempt may have created the file but failed to sync its directory.
        // A retry must finish both syncs before credential deletion can be admitted.
        let meta = regular_file(&path)?.ok_or_else(|| invalid("The account retirement marker was removed."))?;
        let file = File::open(&path)?;
        if identity(&file.metadata()?) != identity(&meta) { return Err(invalid("The account retirement marker changed while opening it.")) }
        file.sync_all()?;
        File::open(&directory)?.sync_all()
    }

    fn cancel_retirement(&self, id: AccountId) -> io::Result<()> {
        let directory = self.paths(id)?.directory;
        if self.retiring(id)? { std::fs::remove_file(directory.join(RETIRING))?; }
        // Also sync on retry when an earlier unlink succeeded but its sync failed.
        File::open(directory)?.sync_all()
    }
}

/// One application's account registry. `in_memory` uses the same slot semantics for the
/// GUI's mock backend and tests, without reading or writing any user files.
pub struct AccountStore {
    disk: Option<Disk>,
    registry: Registry,
    retired: HashSet<AccountId>,
    retiring: HashSet<AccountId>,
    #[cfg(test)]
    retirement_faults: (bool, bool),
}

impl AccountStore {
    pub fn in_memory() -> Self { Self { disk: None, registry: Registry::default(), retired: HashSet::new(), retiring: HashSet::new(), #[cfg(test)] retirement_faults: (false, false) } }

    pub fn open_default() -> io::Result<Self> {
        let root = dirs::data_dir().ok_or_else(|| io::Error::other("No application data directory is available."))?
            .join("rustkeybase").join("gui-v2");
        Self::open_at(root)
    }

    /// `root` is this application's data directory, not the OS-wide data directory.
    pub fn open_at(root: PathBuf) -> io::Result<Self> {
        let disk = Disk::open(root)?;
        let registry = disk.load()?;
        for entry in &registry.entries { disk.paths(entry.id)?; disk.retiring(entry.id)?; }
        Ok(Self { disk: Some(disk), registry, retired: HashSet::new(), retiring: HashSet::new(), #[cfg(test)] retirement_faults: (false, false) })
    }

    pub fn global_vault_path(&self) -> io::Result<PathBuf> {
        let disk = self.disk.as_ref().ok_or_else(|| io::Error::other("An in-memory account list has no vault path."))?;
        disk.check()?;
        let path = disk.root.join("app.vault");
        regular_file(&path)?;
        Ok(path)
    }

    pub fn entries(&self) -> &[AccountRecord] { &self.registry.entries }
    pub fn active(&self) -> Option<AccountId> { self.registry.active }

    /// Persist before an explicitly confirmed credential removal. This fixed, non-secret
    /// marker is independent of the registry: a crash or failed registry update must never
    /// let the GUI provision new credentials into this ID's old directory.
    pub fn begin_retirement(&mut self, id: AccountId) -> io::Result<()> {
        if !self.registry.entries.iter().any(|entry| entry.id == id) { return Err(invalid("The account slot does not exist.")) }
        if let Some(disk) = &self.disk { disk.begin_retirement(id)?; }
        self.retiring.insert(id);
        #[cfg(test)]
        if std::mem::take(&mut self.retirement_faults.0) { return Err(io::Error::other("Synthetic failure after marker publication.")) }
        Ok(())
    }

    pub fn is_retiring(&self, id: AccountId) -> io::Result<bool> {
        if !self.registry.entries.iter().any(|entry| entry.id == id) { return Err(invalid("The account slot does not exist.")) }
        match &self.disk { Some(disk) => disk.retiring(id), None => Ok(self.retiring.contains(&id)) }
    }

    /// Cancel only after a confirmed non-destructive refusal: the core preserved the
    /// live session and all credentials. Uncertain/deletion errors keep the marker.
    pub fn cancel_retirement(&mut self, id: AccountId) -> io::Result<()> {
        if !self.registry.entries.iter().any(|entry| entry.id == id) { return Err(invalid("The account slot does not exist.")) }
        #[cfg(test)]
        if std::mem::take(&mut self.retirement_faults.1) { return Err(io::Error::other("Synthetic marker cancellation failure.")) }
        if let Some(disk) = &self.disk { disk.cancel_retirement(id)?; }
        self.retiring.remove(&id);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fail_retirement_for_test(&mut self, preparation: bool, cancellation: bool) {
        self.retirement_faults = (preparation, cancellation);
    }

    fn commit(&mut self, next: Registry) -> io::Result<()> {
        if let Some(disk) = &self.disk { disk.save(&next)?; }
        self.registry = next;
        Ok(())
    }

    /// Persist an empty slot before its backend can create any account credentials.
    pub fn create_account(&mut self) -> io::Result<AccountRecord> {
        use std::os::unix::fs::DirBuilderExt;
        if self.registry.entries.len() >= MAX_ACCOUNTS {
            return Err(io::Error::other("The account limit has been reached."));
        }
        let (id, created) = loop {
            let id = AccountId::random()?;
            if self.retired.contains(&id) || self.registry.entries.iter().any(|entry| entry.id == id) { continue; }
            if let Some(disk) = &self.disk {
                disk.check()?;
                private_dir(&disk.root.join("accounts"))?;
                let path = disk.root.join("accounts").join(id.to_string());
                match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => break (id, Some(path)),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            } else { break (id, None); }
        };
        let record = AccountRecord { id, username: None };
        let mut next = self.registry.clone();
        next.entries.push(record.clone());
        next.active = Some(id);
        if let Err(e) = self.commit(next) {
            if let Some(path) = created { let _ = std::fs::remove_dir(path); }
            return Err(e);
        }
        Ok(record)
    }

    pub fn set_active(&mut self, id: AccountId) -> io::Result<()> {
        if !self.registry.entries.iter().any(|entry| entry.id == id) {
            return Err(invalid("The account slot does not exist."));
        }
        if self.registry.active == Some(id) { return Ok(()); }
        let mut next = self.registry.clone();
        next.active = Some(id);
        self.commit(next)
    }

    /// Called only with the username of a verified signed-in account. Duplicate accounts
    /// are rejected before metadata changes; the controller can switch to the existing slot.
    pub fn set_username(&mut self, id: AccountId, name: &str) -> io::Result<()> {
        let name = username(name)?;
        if self.registry.entries.iter().any(|entry| entry.id != id && entry.username.as_deref() == Some(&name)) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "This account is already added."));
        }
        let mut next = self.registry.clone();
        let entry = next.entries.iter_mut().find(|entry| entry.id == id)
            .ok_or_else(|| invalid("The account slot does not exist."))?;
        if entry.username.as_deref() == Some(&name) { return Ok(()); }
        entry.username = Some(name);
        self.commit(next)
    }

    /// Forget a selector entry only. Vault/cache cleanup belongs to that account's client,
    /// and never to path recursion in the multi-account controller.
    pub fn remove(&mut self, id: AccountId) -> io::Result<()> {
        if !self.registry.entries.iter().any(|entry| entry.id == id) {
            return Err(invalid("The account slot does not exist."));
        }
        let mut next = self.registry.clone();
        next.entries.retain(|entry| entry.id != id);
        if next.active == Some(id) { next.active = next.entries.first().map(|entry| entry.id); }
        self.commit(next)?;
        self.retired.insert(id);
        self.retiring.remove(&id);
        Ok(())
    }

    pub fn paths(&self, id: AccountId) -> io::Result<AccountPaths> {
        if !self.registry.entries.iter().any(|entry| entry.id == id) {
            return Err(invalid("The account slot does not exist."));
        }
        self.disk.as_ref().ok_or_else(|| io::Error::other("An in-memory account has no vault path."))?.paths(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("rustkeybase-accounts-{}-{}", std::process::id(), AccountId::random().unwrap()));
            Self(path)
        }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

    #[test]
    fn identifiers_and_registry_reject_ambiguous_or_untrusted_paths() {
        for bad in ["", "..", "../vault.bin", "0000000000000000000000000000000/", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "0000000000000000000000000000000g"] {
            assert!(AccountId::parse(bad).is_err());
        }
        let id = AccountId::parse("0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(id.to_string(), "0123456789abcdef0123456789abcdef");
        let record = format!("{id}\talice\n");
        for text in ["old registry".into(), format!("{HEADER}\nactive\t-\n{record}"),
            format!("{HEADER}\nactive\t{id}\n{record}{record}"),
            format!("{HEADER}\nactive\t{id}\n{id}\talice/../../bob\n")] {
            assert!(Registry::parse(&text).is_err());
        }
    }

    #[test]
    fn slots_persist_with_private_permissions_and_an_exclusive_process_lock() {
        use std::os::unix::fs::PermissionsExt;
        let temp = Temp::new();
        let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
        let a = store.create_account().unwrap();
        let b = store.create_account().unwrap();
        store.set_username(a.id, "Alice").unwrap();
        store.set_username(b.id, "bob").unwrap();
        store.set_active(a.id).unwrap();
        assert!(AccountStore::open_at(temp.0.clone()).is_err());
        let paths = store.paths(a.id).unwrap();
        assert_eq!(std::fs::metadata(&temp.0).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&paths.directory).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(temp.0.join(REGISTRY)).unwrap().permissions().mode() & 0o777, 0o600);
        drop(store);
        let store = AccountStore::open_at(temp.0.clone()).unwrap();
        assert_eq!(store.active(), Some(a.id));
        assert_eq!(store.entries().iter().map(|entry| entry.username.as_deref()).collect::<Vec<_>>(), [Some("alice"), Some("bob")]);
        let names = std::fs::read_dir(&temp.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect::<HashSet<_>>();
        assert_eq!(names, [REGISTRY, LOCK, "accounts"].into_iter().map(str::to_string).collect::<HashSet<_>>());
    }

    #[test]
    fn every_account_has_its_own_vault_and_cache_and_removing_a_slot_deletes_neither() {
        let temp = Temp::new();
        let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
        let a = store.create_account().unwrap();
        let b = store.create_account().unwrap();
        let first = store.paths(a.id).unwrap();
        let second = store.paths(b.id).unwrap();
        assert_ne!(first.vault, second.vault);
        assert_ne!(first.cache, second.cache);
        assert_eq!(first.cache, kbcore::msgcache::dir_for(&first.vault));
        std::fs::write(&first.vault, b"synthetic encrypted vault marker").unwrap();
        std::fs::create_dir(&first.cache).unwrap();
        std::fs::write(first.cache.join("marker"), b"synthetic encrypted cache marker").unwrap();
        assert!(!second.vault.exists() && !second.cache.exists());
        store.remove(a.id).unwrap();
        assert!(store.paths(a.id).is_err());
        assert!(first.vault.exists() && first.cache.join("marker").exists());
        let next = store.create_account().unwrap();
        assert_ne!(next.id, a.id);
        assert_ne!(store.paths(next.id).unwrap().vault, first.vault);
    }

    #[test]
    fn duplicate_names_and_failed_persistence_never_mutate_the_registry_snapshot() {
        let temp = Temp::new();
        let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
        let a = store.create_account().unwrap();
        let b = store.create_account().unwrap();
        store.set_username(a.id, "alice").unwrap();
        assert!(store.set_username(b.id, "ALICE").is_err());
        assert!(store.entries()[1].username.is_none());
        std::fs::remove_file(temp.0.join(REGISTRY)).unwrap();
        std::fs::create_dir(temp.0.join(REGISTRY)).unwrap();
        assert!(store.set_username(b.id, "bob").is_err());
        assert!(store.entries()[1].username.is_none());
    }

    #[test]
    fn corrupt_or_oversized_registry_is_not_silently_replaced() {
        let temp = Temp::new();
        std::fs::create_dir(&temp.0).unwrap();
        let path = temp.0.join(REGISTRY);
        let bad = b"not an account registry";
        std::fs::write(&path, bad).unwrap();
        assert!(AccountStore::open_at(temp.0.clone()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bad);
        let oversized = vec![b'x'; MAX_FILE as usize + 1];
        std::fs::write(&path, &oversized).unwrap();
        assert!(AccountStore::open_at(temp.0.clone()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), oversized);
    }

    #[test]
    fn symlinked_registry_account_or_cache_paths_are_refused() {
        use std::os::unix::fs::symlink;
        let temp = Temp::new();
        let victim = Temp::new();
        std::fs::create_dir(&victim.0).unwrap();
        let target = victim.0.join("untouched");
        std::fs::write(&target, b"untouched").unwrap();
        std::fs::create_dir(&temp.0).unwrap();
        symlink(&target, temp.0.join(REGISTRY)).unwrap();
        assert!(AccountStore::open_at(temp.0.clone()).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        std::fs::remove_file(temp.0.join(REGISTRY)).unwrap();
        let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
        let a = store.create_account().unwrap();
        let paths = store.paths(a.id).unwrap();
        symlink(&victim.0, &paths.cache).unwrap();
        assert!(store.paths(a.id).is_err());
        std::fs::remove_file(&paths.cache).unwrap();
        std::fs::remove_dir(&paths.directory).unwrap();
        symlink(&victim.0, &paths.directory).unwrap();
        assert!(store.paths(a.id).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
    }

    #[test]
    fn mock_registry_never_needs_a_disk_path_and_cannot_reuse_retired_slots() {
        let mut store = AccountStore::in_memory();
        let first = store.create_account().unwrap();
        store.set_username(first.id, "alice").unwrap();
        assert!(store.paths(first.id).is_err());
        store.remove(first.id).unwrap();
        assert!(store.entries().is_empty() && store.active().is_none());
        let second = store.create_account().unwrap();
        assert_ne!(second.id, first.id);
        assert_eq!(store.active(), Some(second.id));
    }

    #[test]
    fn retirement_survives_registry_failure_restart_and_does_not_remove_credentials() {
        use std::os::unix::fs::PermissionsExt;
        let temp = Temp::new();
        let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
        let a = store.create_account().unwrap();
        let b = store.create_account().unwrap();
        let paths = store.paths(a.id).unwrap();
        std::fs::write(&paths.vault, b"synthetic encrypted credentials").unwrap();
        assert!(!store.is_retiring(a.id).unwrap());
        store.begin_retirement(a.id).unwrap();
        store.begin_retirement(a.id).unwrap();
        let marker = paths.directory.join(RETIRING);
        assert_eq!(std::fs::metadata(marker).unwrap().permissions().mode() & 0o777, 0o600);
        let index = temp.0.join(REGISTRY);
        let saved = std::fs::read(&index).unwrap();
        std::fs::remove_file(&index).unwrap();
        std::fs::create_dir(&index).unwrap();
        assert!(store.remove(a.id).is_err());
        assert!(store.is_retiring(a.id).unwrap());
        std::fs::remove_dir(&index).unwrap();
        std::fs::write(&index, saved).unwrap();
        drop(store);

        let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
        assert!(store.is_retiring(a.id).unwrap());
        assert!(!store.is_retiring(b.id).unwrap());
        store.remove(a.id).unwrap();
        assert_eq!(std::fs::read(&paths.vault).unwrap(), b"synthetic encrypted credentials");
        let next = store.create_account().unwrap();
        assert_ne!(next.id, a.id);
        assert!(!store.is_retiring(next.id).unwrap());
    }

    #[test]
    fn malformed_or_symlinked_retirement_markers_fail_closed_and_preserve_targets() {
        use std::os::unix::fs::symlink;
        let temp = Temp::new();
        let victim = Temp::new();
        std::fs::create_dir(&victim.0).unwrap();
        let target = victim.0.join("untouched");
        std::fs::write(&target, b"untouched").unwrap();
        let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
        let account = store.create_account().unwrap();
        let marker = store.paths(account.id).unwrap().directory.join(RETIRING);
        symlink(&target, &marker).unwrap();
        assert!(store.begin_retirement(account.id).is_err());
        assert!(store.is_retiring(account.id).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        std::fs::remove_file(&marker).unwrap();
        std::fs::write(&marker, b"incomplete").unwrap();
        assert!(store.begin_retirement(account.id).is_err());
        drop(store);
        assert!(AccountStore::open_at(temp.0.clone()).is_err());
        assert_eq!(std::fs::read(marker).unwrap(), b"incomplete");
    }

    #[test]
    fn canceled_retirement_preserves_the_registered_account_and_credentials_across_restart() {
        let temp = Temp::new();
        let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
        let account = store.create_account().unwrap();
        let paths = store.paths(account.id).unwrap();
        std::fs::write(&paths.vault, b"synthetic preserved credentials").unwrap();
        store.begin_retirement(account.id).unwrap();
        store.cancel_retirement(account.id).unwrap();
        store.cancel_retirement(account.id).unwrap();
        assert!(!store.is_retiring(account.id).unwrap());
        drop(store);
        let store = AccountStore::open_at(temp.0.clone()).unwrap();
        assert_eq!(store.active(), Some(account.id));
        assert!(!store.is_retiring(account.id).unwrap());
        assert_eq!(std::fs::read(&paths.vault).unwrap(), b"synthetic preserved credentials");
    }
}
