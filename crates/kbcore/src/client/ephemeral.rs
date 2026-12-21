//! Exploding messages in a session (docs/protocol/ephemeral.md): the session as the host of the
//! ephemeral-key code, team EKs for reading and sending, background key generation and
//! deletion, and exploding loaded messages on time.

use super::{Event, Loaded, OP_TIMEOUT, Online, to_chat_message};
use crate::chat::{self, Body};
use crate::crypto::{KID_TYPE_DH, Kid};
use crate::ephemeral::{Ek, EkHost, EkVault, MAX_PAIRWISE_MEMBERS, UNAVAILABLE};
use crate::error::{Error, Result};
use crate::msgpack::Value;
use crate::puk::PukRing;
use crate::team::Team;
use crate::user::{KeyStatus, User, UserSource};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// How often keys are renewed and expired ones deleted while online (Go's background loop).
const KEYGEN_TICK: Duration = Duration::from_secs(3600);
/// How often loaded messages are checked for explosion.
const EXPLODE_TICK: Duration = Duration::from_secs(1);
/// A team EK generation not boxed for us is not asked for again for this long.
const MISSING_RETRY: Duration = Duration::from_secs(60);

pub const PAPER_ONLY: &str = "Exploding messages need a device of their own: in paper-key-only mode there \
     are no device ephemeral keys, so exploding messages can be neither sent nor read. Log in \
     as a new device to use them.";

/// Why nothing can be sent into a conversation whose retention policy makes messages explode,
/// in paper-key-only mode.
pub const PAPER_ONLY_FORCED: &str = "Messages in this conversation must explode (its retention \
     policy), but in paper-key-only mode there are no device ephemeral keys to send exploding \
     messages with. Log in as a new device to write here.";

/// Why attachments cannot be sent into a conversation whose retention policy makes messages
/// explode.
pub const FORCED_ATTACHMENT: &str = "Messages in this conversation must explode (its retention \
     policy), and sending exploding attachments is not supported yet: the file was not sent.";

/// Exploding-message state of a session.
#[derive(Default)]
pub(super) struct EkState {
    pub lib: crate::ephemeral::EkLib,
    /// (team id, generation) we could not get a team EK for, and when.
    missing: std::sync::Mutex<HashMap<(String, u64), Instant>>,
}

impl EkState {
    /// After a change of team `id`: its cached latest team EK is not used again, and team EK
    /// boxes not found for us are asked for again.
    pub fn forget_team(&self, id: &str) {
        self.lib.forget_team(id);
        self.missing.lock().unwrap().retain(|(t, _), _| t != id);
    }

    pub fn forget_teams(&self) {
        self.lib.forget_teams();
        self.missing.lock().unwrap().clear();
    }
}

impl EkHost for Online {
    fn ek_vault(&self) -> EkVault {
        self.store.read(|d| d.ephemeral.clone())
    }

    fn ek_update(
        &self,
        f: impl FnOnce(&mut EkVault) -> bool + Send + 'static,
    ) -> impl Future<Output = Result<()>> + Send {
        self.store.update(move |d| Ok(f(&mut d.ephemeral)))
    }

    async fn me(&self, fresh: bool) -> Result<(User, PukRing)> {
        if fresh {
            self.refresh_me().await?;
        }
        let me = Online::me(self);
        Ok((me.user.clone(), me.puks.clone()))
    }

    async fn user_fresh(&self, uid: &str) -> Result<User> {
        if uid == Online::me(self).user.uid {
            return Ok(EkHost::me(self, true).await?.0);
        }
        self.users.invalidate(uid);
        self.user(uid).await
    }

    type Fence = tokio::sync::OwnedRwLockReadGuard<()>;

    async fn may_publish(&self) -> Result<Self::Fence> {
        self.publish_fence().await
    }

    async fn team(&self, id: &str, fresh: bool) -> Result<Arc<Team>> {
        if fresh {
            self.teams.invalidate(id);
        }
        Online::team(self, id).await
    }
}

impl Online {
    pub(super) fn ek(&self) -> Ek<'_, Online> {
        Ek {
            api: &self.api,
            merkle: &self.merkle,
            device_id: &self.device_id,
            keys: &self.keys,
            lib: &self.ephemeral.lib,
            host: self,
        }
    }

    /// The keys to read the exploding messages among `boxed`, using the conversation's
    /// verified team (an upgraded KBFS conversation has a different TLF id). Missing
    /// generations are looked up at most once a minute if not boxed for us.
    pub(super) async fn ek_keys(&self, verified_team: &Team, boxed: &[Value]) -> chat::EkKeys<'_> {
        let now = chat::now_ms();
        let me = Online::me(self);
        let device_ctime = me
            .user
            .keys
            .get(&self.keys.dh.kid())
            .map_or(0, |k| k.delegated_ctime.saturating_mul(1000));
        let mut team = HashMap::new();
        let id = verified_team.id.clone();
        for g in chat::ephemeral_generations(boxed, now) {
            if self.paper_only {
                team.insert(g, Err(format!("{UNAVAILABLE}: {PAPER_ONLY}")));
                continue;
            }
            let key = (id.clone(), g);
            let missing = self.ephemeral.missing.lock().unwrap().get(&key).copied();
            if missing.is_some_and(|t| t.elapsed() < MISSING_RETRY) {
                continue;
            }
            match self.ek().team_ek(&id, g).await {
                Ok(seed) => {
                    team.insert(g, Ok(seed));
                }
                // Not boxed for us: `EkKeys` explains why per message.
                Err(Error::Ephemeral(_)) => {
                    self.ephemeral
                        .missing
                        .lock()
                        .unwrap()
                        .insert(key, Instant::now());
                }
                Err(e) => {
                    team.insert(g, Err(format!("{UNAVAILABLE} (ephemeral key: {e})")));
                }
            }
        }
        chat::EkKeys {
            device_dh: Some(&self.keys.dh),
            team,
            now: chat::now_ms(),
            deadlines: Default::default(),
            device_ctime,
        }
    }

    /// What an exploding send into `team`'s conversation needs: the latest team EK (made if
    /// needed) and, for teams of at most 100 members, every member's unrevoked device
    /// encryption keys for the pairwise MACs (`shouldPairwiseMAC`).
    pub(super) async fn ek_send(&self, team: &Team, lifetime: u64) -> Result<chat::EkSend<'_>> {
        if self.paper_only {
            return Err(Error::Ephemeral(PAPER_ONLY.into()));
        }
        let ek = self.ek().latest_team_ek(&team.id).await?;
        let mac_recipients = if team.members.len() > MAX_PAIRWISE_MEMBERS {
            None
        } else {
            let mut kids: Vec<Kid> = Vec::new();
            for uv in team.members.keys() {
                let uid = uv.split('%').next().unwrap_or_default();
                let user = self.user(uid).await?;
                kids.extend(
                    user.keys
                        .values()
                        .filter(|k| {
                            !k.sibkey
                                && k.status == KeyStatus::Active
                                && k.kid.nacl_public(KID_TYPE_DH).is_some()
                        })
                        .map(|k| k.kid.clone()),
                );
            }
            kids.sort();
            kids.dedup();
            Some(kids)
        };
        Ok(chat::EkSend {
            lifetime,
            generation: ek.generation,
            seed: ek.seed,
            device_dh: &self.keys.dh,
            mac_recipients,
        })
    }

    /// Forget what an exploding send relies on (team members and their keys) before a retry:
    /// the server refuses MACs that miss a member's device (2905).
    pub(super) fn ek_forget(&self, team: &Team) {
        self.ephemeral.forget_team(&team.id);
        for uv in team.members.keys() {
            self.users
                .invalidate(uv.split('%').next().unwrap_or_default());
        }
    }

    /// Explode loaded messages whose time has come: their plaintext (and that of their edits)
    /// is wiped from memory and their new state is announced.
    fn explode_due(&self) {
        let now = chat::now_ms();
        let mut changed: Vec<(Vec<u8>, chat::Item)> = Vec::new();
        {
            let mut all = self.loaded.lock().unwrap();
            for (conv, l) in all.iter_mut() {
                for it in wipe_exploded(l, None, now) {
                    changed.push((conv.clone(), it));
                }
            }
        }
        for (conv, it) in changed {
            for s in chat::render(&[it], None, &HashMap::new()) {
                self.emit(Event::Changed(hex::encode(&conv), to_chat_message(s)));
            }
        }
    }
}

/// Wipe the loaded messages that have exploded (by time, or by an authorized delete when
/// `team` is given) and their superseders; returns the shown ones newly wiped.
pub(super) fn wipe_exploded(l: &mut Loaded, team: Option<&Team>, now: i64) -> Vec<chat::Item> {
    let ids = chat::exploded_ids(l.items.values(), team, now);
    let mut out = Vec::new();
    for id in ids {
        let Some(it) = l.items.get_mut(&id) else {
            continue;
        };
        let Ok(m) = &mut it.msg else { continue };
        if matches!(m.body, Body::Exploded) {
            continue;
        }
        wipe(&mut m.body);
        if it.explode.is_some() && matches!(m.typ, chat::MT_TEXT | chat::MT_ATTACHMENT) {
            out.push(it.clone());
        }
    }
    out
}

/// Replace a message body by [`Body::Exploded`], zeroing its text first.
pub(super) fn wipe(body: &mut Body) {
    match body {
        Body::Text { body: t, .. } | Body::Edit { body: t, .. } => t.zeroize(),
        Body::Attachment(a) | Body::AttachmentUploaded { attachment: a, .. } => {
            let previews = a.previews.iter_mut().chain(a.preview.as_mut());
            for x in std::iter::once(&mut a.object).chain(previews) {
                x.filename.zeroize();
                x.title.zeroize();
                x.key.zeroize();
                x.verify_key.zeroize();
            }
        }
        _ => {}
    }
    *body = Body::Exploded;
}

/// Background work of a session: key generation and deletion right away and hourly (not in
/// paper-only mode, which has no keys), and explosions every second.
pub(super) fn spawn_ephemeral(o: &Arc<Online>) {
    if !o.paper_only {
        let weak = Arc::downgrade(o);
        let mut closed = o.closed.subscribe();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(KEYGEN_TICK);
            loop {
                tokio::select! {
                    _ = closed.wait_for(|c| *c) => return,
                    _ = tick.tick() => {}
                }
                let Some(o) = weak.upgrade() else { return };
                let r = tokio::time::timeout(OP_TIMEOUT, o.guard(o.ek().keygen_if_needed())).await;
                o.outcome(module_path!(), "ephemeral key generation", &r);
            }
        });
    }
    let weak = Arc::downgrade(o);
    let mut closed = o.closed.subscribe();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EXPLODE_TICK);
        loop {
            tokio::select! {
                _ = closed.wait_for(|c| *c) => return,
                _ = tick.tick() => {}
            }
            let Some(o) = weak.upgrade() else { return };
            o.explode_due();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::{BoxEk, Conversation, Outgoing, tests::fixture};
    use crate::client::tests::dispatcher_session;
    use crate::conn::ChatConn;
    use crate::crypto::{DhKey, NaclEncryptionInfo, SigningKey, derive_from_secret, sha256};
    use crate::ephemeral::{EkMeta, StoredBox, StoredDeviceEk};
    use crate::msgpack::{bin, map};
    use crate::vault::SecretString;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    struct Upgraded {
        directory: PathBuf,
        online: Arc<Online>,
        conv: Conversation,
        team: Arc<Team>,
        sender: User,
        boxed: Vec<Value>,
    }

    impl Upgraded {
        async fn new() -> Self {
            let (directory, online, _) = dispatcher_session(ChatConn::disconnected_for_test());
            let mut f = fixture();
            f.conv.tlfid = vec![7; 16];
            f.conv.tlfid[15] = 0x16; // Private KBFS TLF, not a team id.
            f.conv.visibility = chat::VISIBILITY_PRIVATE;
            f.conv.members_type = chat::MEMBERS_IMPTEAMUPGRADE;
            f.conv.id = sha256(&[&f.conv.tlfid[..], &f.conv.topic_id, b"1"].concat()).to_vec();
            let id = "ab".repeat(15) + "24";
            let mut team = Team::with_test_keys(&id, &[(1, [8; 32])], &[], &[hex::encode(&f.conv.tlfid)]);
            team.add_test_key_generation(1);
            let team = Arc::new(team);
            online.tlf_teams.lock().unwrap().insert(f.conv.tlfid.clone(), id.clone());
            online.teams.put(&id, team.clone());
            let mut sender = f.users.values().next().unwrap().clone();
            sender.tail = Some((2, [2; 32]));
            online.users.put(&sender.uid, sender.clone());

            // Actual device -> user -> team EK boxes, saved only under the verified
            // team id. No key is available under the conversation's old TLF id.
            let device_seed = [21; 32];
            let user_seed = [22; 32];
            let team_seed = [23; 32];
            let meta = |seed: &[u8; 32], reason: &str, generation| EkMeta {
                kid: DhKey::from_secret(&derive_from_secret(seed, reason)).kid().to_hex(),
                generation, ctime: chat::now_ms(), ..Default::default()
            };
            let box_seed = |seed: &[u8; 32], recipient_seed: &[u8; 32], reason: &str| {
                let recipient = DhKey::from_secret(&derive_from_secret(recipient_seed, reason));
                NaclEncryptionInfo::seal(seed, &DhKey::from_secret(&[24; 32]), &recipient.kid())
                    .unwrap().to_armored()
            };
            online.store.update(|state| {
                state.ephemeral.device.insert(1, StoredDeviceEk {
                    seed: SecretString::new(hex::encode(device_seed)),
                    meta: meta(&device_seed, "Derived-Ephemeral-Device-NaCl-DH-1", 1),
                    unpublished: false,
                });
                state.ephemeral.user.insert(1, StoredBox {
                    boxed: box_seed(&user_seed, &device_seed, "Derived-Ephemeral-Device-NaCl-DH-1"),
                    parent_generation: 1,
                    meta: meta(&user_seed, "Derived-Ephemeral-User-NaCl-DH-1", 1),
                });
                state.ephemeral.team.entry(id.clone()).or_default().insert(7, StoredBox {
                    boxed: box_seed(&team_seed, &user_seed, "Derived-Ephemeral-User-NaCl-DH-1"),
                    parent_generation: 1,
                    meta: meta(&team_seed, "Derived-Ephemeral-Team-NaCl-DH-1", 7),
                });
                Ok(true)
            }).await.unwrap();
            let root = map([("seqno", 9.into()), ("hash", bin(vec![3; 64]))]);
            let signer = SigningKey::from_seed(&[5; 32]);
            let out = Outgoing {
                conv: &f.conv, tlf_name: "alice", sender_uid: &sender.uid,
                sender_device: sender.devices.keys().next().unwrap(), signer: &signer,
                key: &[8; 32], generation: 1, prev: &[], merkle_root: &root,
                outbox_id: &[9; 16], max_msgid: 0, supersedes: 0, bot_uid: None, deletes: &[],
            };
            let ek = BoxEk { lifetime: 300, generation: 7, seed: &team_seed, macs: None };
            let mut boxed = chat::box_message_with(&out, chat::MT_TEXT,
                chat::text_body("synthetic exploding message"), Some(&ek)).unwrap();
            let Value::Map(fields) = &mut boxed else { unreachable!() };
            let now = chat::now_ms();
            fields.push(("serverHeader".into(), map([
                ("messageID", 1.into()), ("ctime", now.into()), ("n", now.into()),
            ])));
            // Old builds' wrong negative cache must not suppress a valid team EK.
            online.ephemeral.missing.lock().unwrap()
                .insert((hex::encode(&f.conv.tlfid), 7), Instant::now());
            Self { directory, online, conv: f.conv, team, sender, boxed: vec![boxed] }
        }

        fn decrypted(items: &[chat::Item]) {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].msg.as_ref().unwrap().body,
                Body::Text { body: "synthetic exploding message".into(), reply_to: None });
            assert!(items[0].explode.is_some());
        }

        fn finish(self) {
            self.online.close();
            drop(self.online);
            std::fs::remove_dir_all(self.directory).unwrap();
        }
    }

    #[tokio::test]
    async fn upgraded_tlf_reads_exploding_messages_with_the_verified_team_ek() {
        let f = Upgraded::new().await;
        assert_ne!(hex::encode(&f.conv.tlfid), f.team.id);
        let unboxed = f.online.unbox(&f.conv, &f.boxed).await.unwrap();
        assert_eq!(unboxed.team.id, f.team.id);
        Upgraded::decrypted(&unboxed.items);

        // The negative cache and its team-change invalidation share that same id.
        f.online.ephemeral.missing.lock().unwrap().insert((f.team.id.clone(), 7), Instant::now());
        let unavailable = f.online.unbox(&f.conv, &f.boxed).await.unwrap();
        assert!(unavailable.items[0].msg.as_ref().unwrap_err().starts_with(UNAVAILABLE));
        f.online.ephemeral.forget_team(&f.team.id);
        Upgraded::decrypted(&f.online.unbox(&f.conv, &f.boxed).await.unwrap().items);
        f.finish();
    }

    #[tokio::test]
    async fn upgraded_tlf_unknown_sender_retry_uses_the_verified_team_ek() {
        let f = Upgraded::new().await;
        let mut stale = f.sender.clone();
        stale.tail = Some((1, [1; 32]));
        stale.devices.clear();
        let mut users = HashMap::from([(stale.uid.clone(), stale)]);
        let mut items = {
            let ek = f.online.ek_keys(&f.team, &f.boxed).await;
            vec![chat::unbox_with(&f.boxed[0], &f.conv, &chat::Keys::of(&f.conv, &f.team), &users, &ek)]
        };
        assert!(items[0].msg.is_err());
        let calls = std::cell::Cell::new(0);
        f.online.retry_unknown_senders_with(&f.conv, &f.team, &f.boxed, &mut items,
            &mut users, &BTreeMap::new(), |uid| {
                assert_eq!(uid, f.sender.uid);
                calls.set(calls.get() + 1);
                std::future::ready(Some(f.sender.clone()))
            }).await;
        assert_eq!(calls.get(), 1, "the unknown sender was actually refreshed");
        Upgraded::decrypted(&items);
        f.finish();
    }
}
