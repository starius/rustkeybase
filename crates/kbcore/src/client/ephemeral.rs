//! Exploding messages in a session (docs/protocol/ephemeral.md): the session as the host of the
//! ephemeral-key code, team EKs for reading and sending, background key generation and
//! deletion, and exploding loaded messages on time.

use super::{Event, Loaded, OP_TIMEOUT, Online, to_chat_message};
use crate::chat::{self, Body, Conversation};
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

    /// The keys to read the exploding messages among `boxed`: the team EKs of the generations
    /// of those not yet exploded (each looked up at most once a minute if not boxed for us).
    pub(super) async fn ek_keys(&self, conv: &Conversation, boxed: &[Value]) -> chat::EkKeys<'_> {
        let now = chat::now_ms();
        let me = Online::me(self);
        let device_ctime = me
            .user
            .keys
            .get(&self.keys.dh.kid())
            .map_or(0, |k| k.delegated_ctime.saturating_mul(1000));
        let mut team = HashMap::new();
        let id = hex::encode(&conv.tlfid);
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
