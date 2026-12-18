//! One app password, independent account encryption keys.
//!
//! The human password protects only `app.vault`. Each account's vault and message cache
//! remain separate. Changing the password rewraps one small file atomically, so a crash
//! cannot leave different accounts requiring different human passwords.

use crate::accounts::{AccountId, MAX_STORED_ACCOUNTS};
use crate::backend::Secret;
use kbcore::vault::{KeyVault, KeyVaultState, MIN_PASSWORD_LEN, SecretString};
pub use kbcore::vault::PasswordChange;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const CLOSED: &str = "The app vault is locked.";

/// A session handle, safe to move into `spawn_blocking`. All operations serialize, and
/// closing invalidates every clone. Debug never reveals passwords, keys, or the file path.
#[derive(Clone)]
pub struct GlobalVault(Arc<Inner>);

struct Inner {
    closing: AtomicBool,
    state: Mutex<Option<Session>>,
}

struct Session {
    disk: Option<KeyVault>,
    memory: Option<MockGlobalVault>,
    state: KeyVaultState,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(memory) = &self.memory {
            memory.0.lock().unwrap_or_else(|e| e.into_inner()).leased = false;
        }
    }
}

/// Retained storage for the explicit mock backend only. It keeps synthetic keys and a
/// salted password verifier across mock lock/unlock, with an exclusive session lease.
/// Real account keys are always held solely in an encrypted disk keyring.
#[derive(Clone, Default)]
pub struct MockGlobalVault(Arc<Mutex<MockStore>>);

#[derive(Default)]
struct MockStore {
    contents: Option<MockSnapshot>,
    leased: bool,
}

struct MockSnapshot {
    auth: MemoryAuth,
    state: KeyVaultState,
}

impl std::fmt::Debug for MockGlobalVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("MockGlobalVault(..)") }
}

impl MockGlobalVault {
    pub fn presence(&self) -> Result<bool, String> {
        self.0.lock().map(|store| store.contents.is_some()).map_err(|_| "The mock app vault is unavailable.".into())
    }

    pub fn create(&self, password: Secret) -> Result<GlobalVault, String> {
        validate_password(&password)?;
        let auth = MemoryAuth::new(&password)?;
        let mut store = self.0.lock().map_err(|_| "The mock app vault is unavailable.".to_string())?;
        if store.contents.is_some() { return Err("A mock app vault already exists.".into()); }
        let state = KeyVaultState::default();
        store.contents = Some(MockSnapshot { auth, state: state.clone() });
        store.leased = true;
        Ok(GlobalVault::session(Session { disk: None, memory: Some(self.clone()), state }))
    }

    pub fn open(&self, password: Secret) -> Result<GlobalVault, String> {
        let mut store = self.0.lock().map_err(|_| "The mock app vault is unavailable.".to_string())?;
        if store.leased { return Err("Another session is using the mock app vault.".into()); }
        let snapshot = store.contents.as_ref().ok_or_else(|| "No mock app vault exists.".to_string())?;
        if !snapshot.auth.verify(&password) { return Err("Wrong app password or damaged app vault.".into()); }
        let state = snapshot.state.clone();
        store.leased = true;
        Ok(GlobalVault::session(Session { disk: None, memory: Some(self.clone()), state }))
    }
}

/// Only used by the explicitly selected mock backend. A salted verifier avoids retaining
/// even a mock user's password in cleartext for the lifetime of an unlocked app.
struct MemoryAuth {
    salt: Zeroizing<[u8; 32]>,
    digest: Zeroizing<[u8; 32]>,
}

impl MemoryAuth {
    fn new(password: &str) -> Result<Self, String> {
        let mut salt = Zeroizing::new([0; 32]);
        getrandom::fill(salt.as_mut()).map_err(|_| "App vault randomness failed.".to_string())?;
        let digest = Self::derive(&salt, password);
        Ok(Self { salt, digest })
    }

    fn derive(salt: &[u8; 32], password: &str) -> Zeroizing<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(b"rustkeybase/mock-app-vault/v1");
        hash.update(salt);
        hash.update(password.as_bytes());
        Zeroizing::new(hash.finalize().into())
    }

    fn verify(&self, password: &str) -> bool {
        self.digest.as_slice().ct_eq(Self::derive(&self.salt, password).as_slice()).into()
    }
}

impl std::fmt::Debug for GlobalVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("GlobalVault(..)") }
}

fn describe(error: kbcore::error::Error) -> String {
    use kbcore::error::Error;
    match error {
        Error::VaultAuth => "Wrong app password or damaged app vault.".into(),
        Error::VaultInUse => "Another instance is using the app vault.".into(),
        // Details of a damaged file can include attacker-controlled text and file paths.
        _ => "Could not access the encrypted app vault. Its files have been preserved.".into(),
    }
}

fn validate_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!("Use at least {MIN_PASSWORD_LEN} characters for the app password."));
    }
    Ok(())
}

fn validate_state(state: &KeyVaultState) -> Result<(), String> {
    if state.keys.len() > MAX_STORED_ACCOUNTS {
        return Err("The app vault contains too many account keys.".into());
    }
    for (id, key) in &state.keys {
        if AccountId::parse(id).is_err() || !valid_key(key.expose()) {
            return Err("The app vault contains an invalid account key.".into());
        }
    }
    Ok(())
}

fn valid_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn random_key() -> Result<Secret, String> {
    let mut random = Zeroizing::new([0; 32]);
    getrandom::fill(random.as_mut()).map_err(|_| "Account vault randomness failed.".to_string())?;
    let mut key = Secret::new(String::with_capacity(64));
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in random.iter() {
        key.push(HEX[(byte >> 4) as usize] as char);
        key.push(HEX[(byte & 15) as usize] as char);
    }
    Ok(key)
}

impl GlobalVault {
    fn session(session: Session) -> Self {
        Self(Arc::new(Inner { closing: AtomicBool::new(false), state: Mutex::new(Some(session)) }))
    }

    /// False means no filesystem entry exists. An unsafe or unreadable entry is an error,
    /// never a reason to overwrite an existing app vault.
    pub fn presence(path: &Path) -> Result<bool, String> { KeyVault::exists(path).map_err(describe) }

    pub fn create(path: &Path, password: Secret) -> Result<Self, String> {
        validate_password(&password)?;
        let state = KeyVaultState::default();
        let disk = KeyVault::create_new(path, &password, &state).map_err(describe)?;
        Ok(Self::session(Session { disk: Some(disk), memory: None, state }))
    }

    pub fn open(path: &Path, password: Secret) -> Result<Self, String> {
        let (disk, state) = KeyVault::open(path, &password).map_err(describe)?;
        validate_state(&state)?;
        Ok(Self::session(Session { disk: Some(disk), memory: None, state }))
    }

    /// Creates an unlocked mock-only session. It never reads or writes an application file.
    #[cfg(test)]
    pub fn in_memory(password: Secret) -> Result<Self, String> {
        MockGlobalVault::default().create(password)
    }

    fn with<T>(&self, action: impl FnOnce(&mut Session) -> Result<T, String>) -> Result<T, String> {
        if self.0.closing.load(Ordering::Acquire) { return Err(CLOSED.into()); }
        let mut guard = self.0.state.lock().map_err(|_| "The app vault could not be accessed. Lock and unlock the app to retry.".to_string())?;
        if self.0.closing.load(Ordering::Acquire) { return Err(CLOSED.into()); }
        let session = guard.as_mut().ok_or_else(|| CLOSED.to_string())?;
        let result = action(session);
        // A worker already writing at begin_close may finish, but must not return a key
        // for a backend to install after the app has begun locking.
        if self.0.closing.load(Ordering::Acquire) { return Err(CLOSED.into()); }
        result
    }

    /// Lookup never creates a key. An existing account vault with no mapping must fail
    /// closed, rather than silently generating a replacement that cannot unlock it.
    pub fn get_account_key(&self, id: AccountId) -> Result<Option<Secret>, String> {
        self.with(|session| Ok(session.state.keys.get(&id.to_string()).map(|key| Secret::new(key.expose().to_owned()))))
    }

    /// Ensure a key exists and is durably encrypted before any account vault is created.
    pub fn account_key(&self, id: AccountId) -> Result<Secret, String> {
        self.with(|session| {
            if let Some(key) = session.state.keys.get(&id.to_string()) {
                return Ok(Secret::new(key.expose().to_owned()));
            }
            Self::replace_key(session, id)
        })
    }

    /// Explicit replacement for key-vault lifecycle tests. GUI retries use `account_key`
    /// so an interrupted slot keeps the key needed to recover an older vault copy.
    #[cfg(test)]
    pub fn rotate_account_key(&self, id: AccountId) -> Result<Secret, String> {
        self.with(|session| Self::replace_key(session, id))
    }

    fn replace_key(session: &mut Session, id: AccountId) -> Result<Secret, String> {
        let key = random_key()?;
        let mut next = session.state.clone();
        next.keys.insert(id.to_string(), SecretString::new(key.to_string()));
        validate_state(&next)?;
        Self::persist(session, &next)?;
        session.state = next;
        Ok(key)
    }

    /// Remove only after accepted credential retirement. This never deletes account files.
    pub fn remove_account(&self, id: AccountId) -> Result<(), String> {
        self.with(|session| {
            if !session.state.keys.contains_key(&id.to_string()) { return Ok(()); }
            let mut next = session.state.clone();
            next.keys.remove(&id.to_string());
            Self::persist(session, &next)?;
            session.state = next;
            Ok(())
        })
    }

    /// A password change touches only this global encrypted file. The supplied passwords
    /// are zeroized on return, and per-account secrets are neither rotated nor rewritten.
    pub fn change_password(&self, current: Secret, new: Secret) -> Result<PasswordChange, String> {
        self.with(|session| {
            validate_password(&new)?;
            if let Some(disk) = &mut session.disk {
                disk.change_password_checked(&current, &new, &session.state).map_err(describe)
            } else {
                let memory = session.memory.as_ref().ok_or_else(|| CLOSED.to_string())?;
                let mut store = memory.0.lock().map_err(|_| "The mock app vault is unavailable.".to_string())?;
                let snapshot = store.contents.as_mut().ok_or_else(|| CLOSED.to_string())?;
                if !snapshot.auth.verify(&current) { return Err("Wrong app password or damaged app vault.".into()); }
                snapshot.auth = MemoryAuth::new(&new)?;
                Ok(PasswordChange::Changed)
            }
        })
    }

    fn persist(session: &Session, next: &KeyVaultState) -> Result<(), String> {
        if let Some(disk) = &session.disk { disk.save(next).map_err(describe)?; }
        else {
            let memory = session.memory.as_ref().ok_or_else(|| CLOSED.to_string())?;
            let mut store = memory.0.lock().map_err(|_| "The mock app vault is unavailable.".to_string())?;
            let snapshot = store.contents.as_mut().ok_or_else(|| CLOSED.to_string())?;
            snapshot.state = next.clone();
        }
        Ok(())
    }

    /// Remove only slots whose retirement the controller actually confirmed. Missing or
    /// stale plaintext registry entries can never authorize removal of a wrapped key.
    pub fn prune_accounts(&self, retired: &[AccountId]) -> Result<(), String> {
        self.with(|session| {
            let mut next = session.state.clone();
            next.keys.retain(|id, _| !retired.iter().any(|retired| retired.to_string() == *id));
            if next == session.state { return Ok(()); }
            Self::persist(session, &next)?;
            session.state = next;
            Ok(())
        })
    }

    pub fn is_open(&self) -> bool { !self.0.closing.load(Ordering::Acquire) }

    /// Immediately reject new or queued work before waiting for a currently admitted
    /// blocking operation. Every clone shares this irreversible admission cutoff.
    pub fn begin_close(&self) { self.0.closing.store(true, Ordering::Release); }

    /// Wait for any admitted writer, then drop every decrypted account key and the process
    /// lock. Run off the UI thread, and wait for completion before offering Unlock again.
    pub fn close(&self) {
        self.begin_close();
        let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kbcore::vault::{KdfParams, Vault, VaultState};
    use std::path::PathBuf;
    use std::sync::mpsc;

    const PASSWORD: &str = "synthetic app password";
    const CHEAP: KdfParams = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let mut random = [0; 8];
            getrandom::fill(&mut random).unwrap();
            Self(std::env::temp_dir().join(format!("rustkeybase-global-{}-{}", std::process::id(), u64::from_le_bytes(random))))
        }
        fn path(&self) -> PathBuf { self.0.join("app.vault") }
        fn create(&self) -> GlobalVault {
            drop(KeyVault::create_new_with(&self.path(), PASSWORD, &KeyVaultState::default(), CHEAP).unwrap());
            GlobalVault::open(&self.path(), secret(PASSWORD)).unwrap()
        }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

    fn id(value: usize) -> AccountId { AccountId::parse(&format!("{value:032x}")).unwrap() }
    fn secret(value: &str) -> Secret { Secret::new(value.to_owned()) }

    #[test]
    fn one_password_reopens_distinct_account_keys_without_rewriting_account_vaults() {
        let temp = Temp::new();
        let global = temp.create();
        assert!(global.get_account_key(id(1)).unwrap().is_none());
        let alice = global.account_key(id(1)).unwrap();
        let bob = global.account_key(id(2)).unwrap();
        assert_ne!(*alice, *bob);
        assert!(valid_key(&alice) && valid_key(&bob));
        assert_eq!(*global.account_key(id(1)).unwrap(), *alice);
        let alice_path = temp.0.join("alice.vault");
        let bob_path = temp.0.join("bob.vault");
        for (path, key, name) in [(&alice_path, &alice, "alice"), (&bob_path, &bob, "bob")] {
            let state = VaultState { username: name.into(), ..Default::default() };
            drop(Vault::create_with(path, key, &state, CHEAP).unwrap());
        }
        let before = [std::fs::read(&alice_path).unwrap(), std::fs::read(&bob_path).unwrap()];
        assert_eq!(global.change_password(secret(PASSWORD), secret("new shared app password")).unwrap(), PasswordChange::Changed);
        assert_eq!(std::fs::read(&alice_path).unwrap(), before[0]);
        assert_eq!(std::fs::read(&bob_path).unwrap(), before[1]);
        assert_eq!(*global.get_account_key(id(1)).unwrap().unwrap(), *alice);
        global.close();
        assert!(GlobalVault::open(&temp.path(), secret(PASSWORD)).is_err());
        let reopened = GlobalVault::open(&temp.path(), secret("new shared app password")).unwrap();
        assert_eq!(*reopened.get_account_key(id(1)).unwrap().unwrap(), *alice);
        assert_eq!(*reopened.get_account_key(id(2)).unwrap().unwrap(), *bob);
        for (path, key, name) in [(&alice_path, &alice, "alice"), (&bob_path, &bob, "bob")] {
            assert!(Vault::open(path, "new shared app password").is_err());
            assert_eq!(Vault::open(path, key).unwrap().1.username, name);
        }
    }

    #[test]
    fn wrong_password_or_invalid_new_password_leaves_master_unchanged() {
        let temp = Temp::new();
        let global = temp.create();
        let key = global.account_key(id(1)).unwrap();
        let before = std::fs::read(temp.path()).unwrap();
        assert!(global.change_password(secret("wrong password"), secret("new password")).is_err());
        assert!(global.change_password(secret(PASSWORD), secret("short")).is_err());
        assert_eq!(std::fs::read(temp.path()).unwrap(), before);
        assert_eq!(*global.get_account_key(id(1)).unwrap().unwrap(), *key);
        global.close();
        assert!(GlobalVault::open(&temp.path(), secret("wrong password")).is_err());
        assert_eq!(std::fs::read(temp.path()).unwrap(), before);
    }

    #[test]
    fn failed_key_publication_never_returns_or_installs_a_new_mapping() {
        let temp = Temp::new();
        let global = temp.create();
        let original = global.account_key(id(1)).unwrap();
        let backup = temp.0.join("saved-master");
        std::fs::rename(temp.path(), &backup).unwrap();
        std::fs::create_dir(temp.path()).unwrap();
        assert!(global.account_key(id(2)).is_err());
        assert!(global.rotate_account_key(id(1)).is_err());
        assert!(global.remove_account(id(1)).is_err());
        assert!(global.prune_accounts(&[id(1)]).is_err());
        assert!(global.get_account_key(id(2)).unwrap().is_none());
        assert_eq!(*global.get_account_key(id(1)).unwrap().unwrap(), *original);
        std::fs::remove_dir(temp.path()).unwrap();
        std::fs::rename(backup, temp.path()).unwrap();
        global.close();
        let reopened = GlobalVault::open(&temp.path(), secret(PASSWORD)).unwrap();
        assert_eq!(*reopened.get_account_key(id(1)).unwrap().unwrap(), *original);
        assert!(reopened.get_account_key(id(2)).unwrap().is_none());
    }

    #[test]
    fn retired_mappings_are_pruned_atomically_without_changing_live_account_keys() {
        let temp = Temp::new();
        let global = temp.create();
        let live = global.account_key(id(1)).unwrap();
        for value in 2..=MAX_STORED_ACCOUNTS { global.account_key(id(value)).unwrap(); }
        assert!(global.account_key(id(MAX_STORED_ACCOUNTS + 1)).is_err());
        global.prune_accounts(&(2..=MAX_STORED_ACCOUNTS).map(id).collect::<Vec<_>>()).unwrap();
        assert_eq!(*global.account_key(id(1)).unwrap(), *live);
        assert!(global.get_account_key(id(2)).unwrap().is_none());
        let fresh = global.account_key(id(MAX_STORED_ACCOUNTS + 1)).unwrap();
        let rotated = global.rotate_account_key(id(1)).unwrap();
        assert_ne!(*rotated, *live);
        global.close();
        let reopened = GlobalVault::open(&temp.path(), secret(PASSWORD)).unwrap();
        assert_eq!(*reopened.get_account_key(id(1)).unwrap().unwrap(), *rotated);
        assert_eq!(*reopened.get_account_key(id(MAX_STORED_ACCOUNTS + 1)).unwrap().unwrap(), *fresh);
        assert!(reopened.get_account_key(id(2)).unwrap().is_none());
        reopened.remove_account(id(1)).unwrap();
        reopened.remove_account(id(1)).unwrap();
        assert!(reopened.get_account_key(id(1)).unwrap().is_none());
    }

    #[test]
    fn missing_or_stale_registry_cannot_discard_intact_account_keys() {
        let temp = Temp::new();
        let mut accounts = crate::accounts::AccountStore::open_at(temp.0.clone()).unwrap();
        let alice = accounts.create_account().unwrap();
        let index = temp.0.join("accounts.index");
        let stale_index = std::fs::read(&index).unwrap();
        let bob = accounts.create_account().unwrap();
        accounts.set_username(bob.id, "bob").unwrap();
        let complete_index = std::fs::read(&index).unwrap();
        let path = accounts.paths(bob.id).unwrap().vault;
        let global = temp.create();
        let alice_key = global.account_key(alice.id).unwrap();
        let bob_key = global.account_key(bob.id).unwrap();
        let state = VaultState { username: "bob".into(), ..Default::default() };
        drop(Vault::create_with(&path, &bob_key, &state, CHEAP).unwrap());
        let original = std::fs::read(temp.path()).unwrap();
        drop(accounts);
        std::fs::remove_file(&index).unwrap();
        assert!(crate::accounts::AccountStore::open_at(temp.0.clone()).is_err());
        assert_eq!(std::fs::read(temp.path()).unwrap(), original);
        std::fs::write(&index, stale_index).unwrap();
        let accounts = crate::accounts::AccountStore::open_at(temp.0.clone()).unwrap();
        assert!(!accounts.entries().iter().any(|entry| entry.id == bob.id));
        assert!(accounts.retired_accounts().is_empty());
        global.prune_accounts(&accounts.retired_accounts()).unwrap();
        assert_eq!(*global.get_account_key(alice.id).unwrap().unwrap(), *alice_key);
        assert_eq!(*global.get_account_key(bob.id).unwrap().unwrap(), *bob_key);
        assert_eq!(std::fs::read(temp.path()).unwrap(), original);
        drop(accounts);
        std::fs::write(index, complete_index).unwrap();
        global.close();
        let reopened = GlobalVault::open(&temp.path(), secret(PASSWORD)).unwrap();
        let key = reopened.get_account_key(bob.id).unwrap().unwrap();
        assert_eq!(Vault::open(&path, &key).unwrap().1.username, "bob");
    }

    #[test]
    fn close_cuts_off_queued_work_and_old_handles_cannot_write_into_reopened_session() {
        let temp = Temp::new();
        let global = temp.create();
        global.account_key(id(1)).unwrap();
        let guard = global.0.state.lock().unwrap();
        let pending = global.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        let queued = std::thread::spawn(move || { ready_tx.send(()).unwrap(); pending.rotate_account_key(id(1)) });
        ready_rx.recv().unwrap();
        global.begin_close();
        assert!(!global.is_open());
        assert!(global.get_account_key(id(1)).is_err());
        drop(guard);
        assert!(queued.join().unwrap().is_err());
        global.close();
        let reopened = GlobalVault::open(&temp.path(), secret(PASSWORD)).unwrap();
        let fresh = reopened.rotate_account_key(id(1)).unwrap();
        assert!(global.account_key(id(2)).is_err());
        assert!(global.remove_account(id(1)).is_err());
        assert!(global.change_password(secret(PASSWORD), secret("stale new password")).is_err());
        assert_eq!(*reopened.get_account_key(id(1)).unwrap().unwrap(), *fresh);
    }

    #[test]
    fn close_waits_for_admitted_writes_and_does_not_return_their_keys_after_cutoff() {
        let temp = Temp::new();
        let global = temp.create();
        let worker = global.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (continue_tx, continue_rx) = mpsc::channel();
        let write = std::thread::spawn(move || worker.with(|session| {
            started_tx.send(()).unwrap();
            continue_rx.recv().unwrap();
            GlobalVault::replace_key(session, id(1))
        }));
        started_rx.recv().unwrap();
        global.begin_close();
        let closer = global.clone();
        let (closed_tx, closed_rx) = mpsc::channel();
        let close = std::thread::spawn(move || { closer.close(); closed_tx.send(()).unwrap(); });
        assert!(matches!(closed_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        assert!(GlobalVault::open(&temp.path(), secret(PASSWORD)).is_err());
        continue_tx.send(()).unwrap();
        assert!(write.join().unwrap().is_err());
        close.join().unwrap();
        closed_rx.recv().unwrap();
        let reopened = GlobalVault::open(&temp.path(), secret(PASSWORD)).unwrap();
        assert!(reopened.get_account_key(id(1)).unwrap().is_some());
        assert!(global.get_account_key(id(1)).is_err());
    }

    #[test]
    fn mock_backing_keeps_synthetic_keys_and_password_changes_across_lock_unlock() {
        let backing = MockGlobalVault::default();
        assert!(!backing.presence().unwrap());
        let session = backing.create(secret(PASSWORD)).unwrap();
        let key = session.account_key(id(1)).unwrap();
        assert!(backing.presence().unwrap());
        assert!(backing.open(secret(PASSWORD)).is_err());
        assert!(backing.create(secret(PASSWORD)).is_err());
        assert!(session.change_password(secret("wrong password"), secret("new password")).is_err());
        session.change_password(secret(PASSWORD), secret("new password")).unwrap();
        session.close();
        assert!(backing.open(secret(PASSWORD)).is_err());
        let reopened = backing.open(secret("new password")).unwrap();
        assert_eq!(*reopened.account_key(id(1)).unwrap(), *key);
        assert!(session.get_account_key(id(1)).is_err());
        drop(reopened);
        assert!(backing.open(secret("new password")).is_ok());
        assert!(!format!("{backing:?} {session:?}").contains(PASSWORD));
        assert!(!format!("{backing:?} {session:?}").contains(key.as_str()));
    }

    #[test]
    fn malformed_encrypted_account_key_mappings_fail_without_replacing_files() {
        for (slot, key) in [("../account", "a".repeat(64)), (&id(1).to_string(), "a".repeat(63)),
            (&id(1).to_string(), "A".repeat(64))] {
            let temp = Temp::new();
            let state = KeyVaultState { keys: std::collections::BTreeMap::from([(slot.into(), SecretString::new(key))]), ..Default::default() };
            drop(KeyVault::create_new_with(&temp.path(), PASSWORD, &state, CHEAP).unwrap());
            let before = std::fs::read(temp.path()).unwrap();
            assert!(GlobalVault::open(&temp.path(), secret(PASSWORD)).is_err());
            assert_eq!(std::fs::read(temp.path()).unwrap(), before);
            assert!(GlobalVault::presence(&temp.path()).unwrap());
            assert!(GlobalVault::create(&temp.path(), secret(PASSWORD)).is_err());
        }
    }

    #[test]
    fn mock_password_validation_counts_characters_and_keeps_debug_redacted() {
        assert!(GlobalVault::in_memory(secret("short")).is_err());
        let password = "🔑🔑🔑🔑🔑🔑🔑🔑";
        let session = GlobalVault::in_memory(secret(password)).unwrap();
        let key = session.account_key(id(1)).unwrap();
        let debug = format!("{session:?}");
        assert!(!debug.contains(password));
        assert!(!debug.contains(key.as_str()));
        session.change_password(secret(password), secret(PASSWORD)).unwrap();
        session.close();
    }
}
