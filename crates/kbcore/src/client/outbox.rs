//! Local, initialized-session metadata for uncertain outgoing sends. No plaintext is kept.

use super::*;

pub type OutgoingDeadline = (String, [u8; 16], Instant);
type Key = (Vec<u8>, [u8; 16]);
type Decoded = (String, Vec<u8>, [u8; 16]);

#[derive(Default)]
pub(super) struct PendingSends(HashMap<Key, Option<Instant>>);

impl PendingSends {
    pub(super) fn begin(&mut self, conv: &[u8], id: [u8; 16]) {
        self.0.entry((conv.to_vec(), id)).or_default();
    }

    pub(super) fn prepared(&mut self, conv: &[u8], id: &[u8], lifetime: u64, now: Instant) {
        let Ok(id) = <[u8; 16]>::try_from(id) else { return };
        let Some(deadline) = self.0.get_mut(&(conv.to_vec(), id)) else { return };
        let next = now.checked_add(Duration::from_secs(lifetime)).unwrap_or(now);
        *deadline = Some(deadline.map_or(next, |old| old.min(next)));
    }

    pub(super) fn forget(&mut self, conv: &[u8], id: [u8; 16]) {
        self.0.remove(&(conv.to_vec(), id));
    }
}

impl Client {
    /// Local expiry hints for uncertain outgoing plaintext copies. This never initializes a
    /// session or makes a network request. `forget` removes only those exact completed GUI
    /// entries; retries retain their original hint and never extend it.
    pub async fn outgoing_deadlines(
        &self,
        requested: &[(String, [u8; 16])],
        forget: &[(String, [u8; 16])],
    ) -> Result<Vec<OutgoingDeadline>> {
        let (_, cell, _) = self.current().await?;
        let Some(online) = cell.get() else { return Ok(Vec::new()) };
        if online.is_closed() { return Err(locked()) }
        let decode = |rows: &[(String, [u8; 16])]| -> Result<Vec<Decoded>> {
            rows.iter().map(|(conv, id)| Ok((conv.clone(), hex::decode(conv).map_err(client_err)?, *id))).collect()
        };
        let (requested, forget) = (decode(requested)?, decode(forget)?);
        let mut sends = online.pending_sends.lock().unwrap();
        for (_, conv, id) in forget { sends.forget(&conv, id); }
        Ok(requested.into_iter().filter_map(|(name, conv, id)| {
            Some((name, id, sends.0.get(&(conv, id)).copied().flatten()?))
        }).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_deadlines_only_shorten_and_are_scoped_to_the_conversation() {
        let mut sends = PendingSends::default();
        let now = Instant::now();
        let id = [1; 16];
        sends.begin(&[1; 32], id);
        sends.begin(&[2; 32], id);
        sends.prepared(&[1; 32], &id, 600, now);
        sends.prepared(&[1; 32], &id, 30, now + Duration::from_secs(5));
        sends.prepared(&[1; 32], &id, 600, now + Duration::from_secs(10));
        assert_eq!(sends.0[&(vec![1; 32], id)], Some(now + Duration::from_secs(35)));
        assert_eq!(sends.0[&(vec![2; 32], id)], None);
        sends.forget(&[1; 32], id);
        assert!(!sends.0.contains_key(&(vec![1; 32], id)));
        assert!(sends.0.contains_key(&(vec![2; 32], id)));
    }

    #[tokio::test]
    async fn deadline_getter_never_initializes_an_account_session() {
        let dir = std::env::temp_dir().join(format!("kbcore-deadline-local-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let path = dir.join("vault.bin");
        let state = VaultState { uid: "aa".repeat(16), username: "synthetic_account".into(), ..Default::default() };
        let fast = crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        drop(Vault::create_with(&path, "password1", &state, fast).unwrap());
        let client = Client::new(path);
        client.unlock("password1").await.unwrap();
        let (_, cell, _) = client.current().await.unwrap();
        assert!(cell.get().is_none());
        assert!(client.outgoing_deadlines(&[("01".repeat(32), [7; 16])], &[]).await.unwrap().is_empty());
        assert!(cell.get().is_none(), "metadata access cannot start login, networking or background workers");
        client.lock().await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}
