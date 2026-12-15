//! Team audits (S4), run in the background after team loads.
//!
//! * The **Merkle audit** (`teams/audit.go`) probes the Merkle tree's history for the team's
//!   leaf: before the team's head link the leaf must be absent (pre-probes; nobody occupied
//!   the id earlier), and after it every chain tail the tree recorded must be a link of the
//!   chain we verified, in non-decreasing order (post-probes; the server did not show others a
//!   different chain, or roll ours back). Probes are random roots since the last audit, looked
//!   up through skip pointers from our verified root ([`Merkle::lookup_leaf_at`]).
//! * The **box audit** (`teams/box_audit.go`) checks that the team's latest key was boxed for
//!   its members' current per-user keys: each member's PUK as of the latest rotation (or their
//!   addition, if later) must still be their PUK now. A mismatch means the team should have
//!   been rotated (a member rotated their PUK, e.g. revoked a device). As Go, a failing retry
//!   rotates the team (in the client), and repeated failures are reported as Go's jail does.

use std::collections::BTreeMap;
use std::future::Future;

use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::merkle::{At, CHECKPOINT_SEQNO, Merkle, Triple};
use crate::team::{Role, Team};
use crate::user::{LinkId, User, UserSource};

/// Desktop parameters (`desktopParams`).
pub const NUM_PRE_PROBES: usize = 20;
pub const NUM_POST_PROBES: usize = 20;
/// Re-audit once the Merkle tree moved this far since the last audit (`MerkleMovementTrigger`).
pub const MERKLE_MOVEMENT_TRIGGER: u64 = 10_000;
pub const PARALLELISM: usize = 4;
/// Box audits: attempts of a failing audit before it is reported (`MaxBoxAuditRetryAttempts`).
pub const MAX_BOX_ATTEMPTS: u32 = 6;
/// Box audits: how often a passing team is re-audited, and a failing one retried (seconds).
pub const BOX_AUDIT_INTERVAL: i64 = 24 * 3600;
pub const BOX_RETRY_INTERVAL: i64 = 3600;

/// One completed Merkle audit (`keybase1.Audit`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Audit {
    /// Unix seconds.
    pub time: i64,
    pub max_merkle_seqno: u64,
    pub max_chain_seqno: u64,
    pub max_hidden_seqno: u64,
    pub max_merkle_probe: u64,
}

/// A post-probe: which audit made it and the team seqno the tree had then.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Probe {
    pub index: usize,
    pub team_seqno: u64,
}

/// A team's Merkle audit history (`keybase1.AuditHistory`), kept in the vault.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditHistory {
    pub audits: Vec<Audit>,
    /// Merkle seqno -> probe.
    pub post_probes: BTreeMap<u64, Probe>,
    /// Chain seqno -> link id (hex) of the audited tails.
    pub tails: BTreeMap<u64, String>,
    pub hidden_tails: BTreeMap<u64, String>,
    /// Probes of a failed audit, tried again first.
    pub pre_probes_to_retry: Vec<u64>,
    pub post_probes_to_retry: Vec<u64>,
    pub prior_merkle_seqno: u64,
}

/// What a Merkle audit checks: the verified chain and the root it was verified at.
pub struct AuditInput<'a> {
    /// Merkle seqno named by the team's head link (`HeadMerkle`).
    pub head_merkle: u64,
    pub links: &'a [LinkId],
    /// The hidden chain, or empty when it is not audited (`STANDARD_NO_HIDDEN`: restricted bots
    /// and teams loaded as a subteam's ancestor).
    pub hidden: &'a [LinkId],
    /// The verified root the chain's tail was checked against.
    pub latest_merkle: u64,
    /// Unix seconds.
    pub now: i64,
}

/// Why an audit did not pass.
#[derive(Debug)]
pub enum AuditFailure {
    /// The server or network failed (retried at the next audit).
    Transient(Error),
    /// The tree or the stored history contradicts the chain: report it.
    Bad(String),
}

impl AuditFailure {
    fn from_lookup(e: Error) -> AuditFailure {
        match e {
            Error::Http { .. } | Error::Api { .. } | Error::Io(_) => AuditFailure::Transient(e),
            e => AuditFailure::Bad(e.to_string()),
        }
    }
}

/// Is this team due for a Merkle audit? (`auditLocked`'s short-circuits: nothing new since the
/// last audit, or the last audit is recent; the stored tail must still be in the chain.)
pub fn merkle_audit_due(
    h: Option<&AuditHistory>,
    input: &AuditInput,
) -> std::result::Result<bool, AuditFailure> {
    let Some(h) = h else { return Ok(true) };
    let Some(last) = h.audits.last() else {
        return Ok(true);
    };
    let max_chain = input.links.len() as u64;
    if last.max_chain_seqno >= max_chain {
        return Ok(false);
    }
    check_tail(h, last, input)?;
    Ok(input.latest_merkle.saturating_sub(last.max_merkle_seqno) >= MERKLE_MOVEMENT_TRIGGER)
}

/// The previously audited tail must still be part of the chain (`checkTail`).
fn check_tail(
    h: &AuditHistory,
    last: &Audit,
    input: &AuditInput,
) -> std::result::Result<(), AuditFailure> {
    let link = |chain: &[LinkId], s: u64| {
        (s > 0)
            .then(|| chain.get(s as usize - 1))
            .flatten()
            .map(hex::encode)
    };
    let tail = h.tails.get(&last.max_chain_seqno);
    match link(input.links, last.max_chain_seqno) {
        None => {
            return Err(AuditFailure::Bad(format!(
                "last audit ended at {}, but wasn't found in new chain",
                last.max_chain_seqno
            )));
        }
        Some(l) if Some(&l) != tail => {
            return Err(AuditFailure::Bad(format!(
                "bad chain tail mismatch at chain link {}",
                last.max_chain_seqno
            )));
        }
        _ => {}
    }
    if input.hidden.is_empty() || last.max_hidden_seqno == 0 {
        return Ok(());
    }
    let tail = h.hidden_tails.get(&last.max_hidden_seqno);
    match link(input.hidden, last.max_hidden_seqno) {
        Some(l) if Some(&l) == tail => Ok(()),
        _ => Err(AuditFailure::Bad(format!(
            "hidden chain tail mismatch at chain link {}",
            last.max_hidden_seqno
        ))),
    }
}

/// A random number in `[lo, hi]`.
fn rand_in(lo: u64, hi: u64) -> u64 {
    let r = u64::from_le_bytes(crate::crypto::random_bytes::<8>());
    lo + r % (hi - lo + 1)
}

/// Pick probe roots in `[left, right]` (`scheduleProbes`): the probes to retry, then up to
/// `n` random new ones not probed before; sorted.
fn schedule(
    previous: &BTreeMap<u64, Probe>,
    left: u64,
    right: u64,
    in_range: usize,
    n: usize,
    retry: &[u64],
) -> Vec<u64> {
    if in_range > n || right < left || right - left < in_range as u64 {
        return Vec::new();
    }
    let mut out: Vec<u64> = retry.to_vec();
    for _ in 0..n.saturating_sub(retry.len()) {
        let x = rand_in(left, right);
        if !previous.contains_key(&x) && !out.contains(&x) {
            out.push(x);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Look the probes up, [`PARALLELISM`] at a time.
async fn lookup_all<F, Fut>(
    probes: &[u64],
    lookup: &F,
) -> std::result::Result<Vec<Option<Triple>>, AuditFailure>
where
    F: Fn(u64) -> Fut,
    Fut: Future<Output = Result<Option<Triple>>>,
{
    // Collected first: a lazy iterator of borrowing closures would not be `Send` for spawning.
    let futs: Vec<Fut> = probes.iter().map(|&m| lookup(m)).collect();
    let got: Vec<Result<Option<Triple>>> = futures_util::stream::iter(futs)
        .buffered(PARALLELISM)
        .collect()
        .await;
    got.into_iter()
        .map(|r| r.map_err(AuditFailure::from_lookup))
        .collect()
}

/// Run a Merkle audit (`auditLocked` after its short-circuits; see [`merkle_audit_due`]).
/// `lookup(m)` returns the team's chain tail in the Merkle tree at root `m` (verified through
/// skip pointers from our root). Returns the history to store (also on failure: the probes to
/// retry) and the outcome.
pub async fn merkle_audit<F, Fut>(
    history: Option<&AuditHistory>,
    input: &AuditInput<'_>,
    lookup: F,
) -> (Option<AuditHistory>, std::result::Result<(), AuditFailure>)
where
    F: Fn(u64) -> Fut,
    Fut: Future<Output = Result<Option<Triple>>>,
{
    let mut h = history.cloned().unwrap_or_default();
    let index = h.audits.len();
    let max_chain = input.links.len() as u64;
    let max_hidden = input.hidden.len() as u64;

    // Pre-probes: the leaf is absent before the team's head (`doPreProbes`). Like Go, they
    // are not recorded, so every audit draws new ones.
    let pre = schedule(
        &BTreeMap::new(),
        CHECKPOINT_SEQNO,
        input.head_merkle,
        0,
        NUM_PRE_PROBES,
        &h.pre_probes_to_retry,
    );
    let pre_result = match lookup_all(&pre, &lookup).await {
        Ok(got) => match pre.iter().zip(&got).find(|(_, t)| t.is_some()) {
            Some((m, t)) => Err(AuditFailure::Bad(format!(
                "merkle root should not have had a leaf for the team: got seqno {} at merkle \
                 seqno {m}",
                t.map_or(0, |t| t.seqno)
            ))),
            None => Ok(()),
        },
        Err(e) => Err(e),
    };
    if let Err(e) = pre_result {
        h.pre_probes_to_retry = pre;
        return (Some(h), Err(e));
    }

    // Post-probes: every tail the tree recorded after the head is ours, in order
    // (`doPostProbes`), from the last audit's highest probe on.
    let last_max = h.audits.last().map_or(0, |a| a.max_merkle_probe);
    let (mut low, mut prev) = (input.head_merkle, None);
    if last_max > 0
        && let Some(p) = h.post_probes.get(&last_max)
    {
        low = last_max;
        prev = Some(p.team_seqno);
    }
    let low = low.max(CHECKPOINT_SEQNO);
    let post = schedule(
        &h.post_probes,
        low,
        input.latest_merkle,
        0,
        NUM_POST_PROBES,
        &h.post_probes_to_retry,
    );
    let mut max_probe = 0;
    let post_result = match lookup_all(&post, &lookup).await {
        Ok(got) => {
            let mut r = Ok(());
            for (&m, t) in post.iter().zip(&got) {
                let team = t.map_or(0, |t| t.seqno);
                if let Some(t) = t
                    && t.seqno > 0
                {
                    match input.links.get(t.seqno as usize - 1) {
                        None => {
                            r = Err(AuditFailure::Bad(format!(
                                "team chain rollback: merkle seqno {m} referred to team chain \
                                 seqno {} which is not part of our chain (which at merkle seqno \
                                 {} ends at {max_chain})",
                                t.seqno, input.latest_merkle
                            )));
                            break;
                        }
                        Some(l) if *l != t.link_id => {
                            r = Err(AuditFailure::Bad(format!(
                                "team chain linkID mismatch at {} via merkle seqno {m}",
                                t.seqno
                            )));
                            break;
                        }
                        _ => {}
                    }
                }
                if prev.is_some_and(|p| p > team) {
                    r = Err(AuditFailure::Bad(format!(
                        "team chain unexpected jump: {} > {team} via merkle seqno {m}",
                        prev.unwrap_or(0)
                    )));
                    break;
                }
                max_probe = max_probe.max(m);
                prev = Some(team);
                h.post_probes.insert(
                    m,
                    Probe {
                        index,
                        team_seqno: team,
                    },
                );
            }
            r
        }
        Err(e) => Err(e),
    };
    if let Err(e) = post_result {
        // Only the stored history's probes count; this audit's are retried.
        let mut stored = history.cloned().unwrap_or_default();
        stored.pre_probes_to_retry = Vec::new();
        stored.post_probes_to_retry = post;
        return (Some(stored), Err(e));
    }
    if pre.is_empty() && post.is_empty() {
        return (None, Ok(()));
    }
    h.audits.push(Audit {
        time: input.now,
        max_merkle_seqno: input.latest_merkle,
        max_chain_seqno: max_chain,
        max_hidden_seqno: max_hidden,
        max_merkle_probe: max_probe,
    });
    h.prior_merkle_seqno = input.head_merkle;
    if let Some(l) = input.links.last() {
        h.tails.insert(max_chain, hex::encode(l));
    }
    if let Some(l) = input.hidden.last() {
        h.hidden_tails.insert(max_hidden, hex::encode(l));
    }
    h.pre_probes_to_retry = Vec::new();
    h.post_probes_to_retry = Vec::new();
    (Some(h), Ok(()))
}

/// The audit's input for a loaded team, if it can be audited: anchored to a Merkle root, with
/// its head link's root known.
pub fn audit_input(t: &Team, hidden: bool, now: i64) -> Option<AuditInput<'_>> {
    let head = t.merkle_roots.get(&1)?;
    (t.merkle_seqno > 0).then_some(AuditInput {
        head_merkle: head.seqno,
        links: &t.links,
        hidden: if hidden { &t.hidden_links } else { &[] },
        latest_merkle: t.merkle_seqno,
        now,
    })
}

/// Run a Merkle audit of `t` against the live tree.
pub async fn audit_team(
    merkle: &Merkle,
    api: &crate::api::Api,
    t: &Team,
    history: Option<&AuditHistory>,
    input: &AuditInput<'_>,
) -> (Option<AuditHistory>, std::result::Result<(), AuditFailure>) {
    let public = t.public;
    let id = t.id.as_str();
    // Boxed: keeps the lookups `Send` for any lifetime (spawned audits).
    let lookup = |m| -> BoxFuture<'_, Result<Option<Triple>>> {
        Box::pin(async move {
            let leaf = merkle.lookup_leaf_at(api, id, At::Seqno(m)).await?;
            Ok(if public { leaf.public } else { leaf.private })
        })
    };
    merkle_audit(history, input, lookup).await
}

/// A team's box audit state (`BoxAuditLog`, condensed), kept in the vault.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BoxAuditLog {
    /// The last audit did not pass; attempts so far.
    pub failed_attempts: u32,
    /// Unix seconds of the last attempt.
    pub last_attempt: i64,
    pub last_error: Option<String>,
}

impl BoxAuditLog {
    pub fn due(&self, now: i64) -> bool {
        let wait = if self.failed_attempts > 0 {
            BOX_RETRY_INTERVAL
        } else {
            BOX_AUDIT_INTERVAL
        };
        now - self.last_attempt >= wait
    }
}

/// Outcome of a box audit attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum BoxResult {
    /// Not ours to audit (`OK_NOT_ATTEMPTED_*`).
    NotAttempted(&'static str),
    Verified,
    /// Members whose per-user key changed since the team's key was boxed for them (uids).
    Mismatch(Vec<String>),
}

/// Members (and a subteam's implicit admins) by UV with the Merkle seqno at which their key
/// boxes were made (`getPUKCheckpoints`): the latest rotation, or with `fast_forward` the
/// member's latest role change if later.
pub fn puk_checkpoints(t: &Team, at: u64, fast_forward: bool) -> BTreeMap<String, u64> {
    let points = |t: &Team, admins_only: bool| {
        let mut out = BTreeMap::new();
        for (uv, &role) in &t.members {
            if role == Role::None || (admins_only && role < Role::Admin) {
                continue;
            }
            let mut latest = at;
            if fast_forward
                && let Some((s, _)) = t.last_role_change(uv)
                && let Some(r) = t.merkle_roots.get(&s)
            {
                latest = latest.max(r.seqno);
            }
            out.insert(uv.clone(), latest);
        }
        out
    };
    let mut out = points(t, false);
    for a in &t.ancestors {
        for (uv, m) in points(a, true) {
            let e = out.entry(uv).or_insert(m);
            *e = (*e).max(m);
        }
    }
    out
}

/// The per-user key (its sigchain seqno) incarnation `eldest_seqno` of `u` had at Merkle root
/// `root`, when its chain was at `chain_seqno` (`GetPerUserKeyAtSeqno`): `None` once that
/// incarnation was reset (its reset's root <= `root`, from the verified reset chain), or if it
/// never had a PUK.
pub fn puk_at(u: &User, eldest_seqno: u64, chain_seqno: u64, root: u64) -> Result<Option<u64>> {
    let (current, inc) = std::iter::once((true, u))
        .chain(u.past.iter().map(|p| (false, p)))
        .find(|(_, i)| i.subchain_start == eldest_seqno)
        .ok_or_else(|| Error::Team(format!("{} has no incarnation at seqno {eldest_seqno}", u.username)))?;
    if current && inc.eldest.is_none() {
        // Reset, with no new eldest link: the current "incarnation" has no keys.
        return Ok(None);
    }
    if !current {
        let reset = inc.reset_merkle_seqno.ok_or_else(|| {
            Error::Team(format!("{}: reset of incarnation {eldest_seqno} not dated", u.username))
        })?;
        if reset <= root {
            return Ok(None);
        }
    }
    if u.tail.is_none_or(|(s, _)| s < chain_seqno) {
        return Err(Error::Team(format!("{}'s loaded sigchain is stale", u.username)));
    }
    if inc.puks.is_empty() {
        return Ok(None);
    }
    inc.puks
        .values()
        .map(|p| p.seqno)
        .filter(|&s| s <= chain_seqno)
        .max()
        .map(Some)
        .ok_or_else(|| Error::Team(format!("no per-user key of {} at seqno {chain_seqno}", u.username)))
}

/// Box summary (`boxPublicSummary` table): uid -> the highest PUK seqno among its UVs.
async fn summary(
    api: &crate::api::Api,
    merkle: &Merkle,
    points: &BTreeMap<String, u64>,
    users: &BTreeMap<String, User>,
) -> Result<BTreeMap<String, u64>> {
    let lookups = points.iter().map(|(uv, &m)| -> BoxFuture<'_, Result<(String, Option<u64>)>> {
        Box::pin(async move {
        let (uid, e) = uv.split_once('%').unwrap_or((uv.as_str(), "1"));
        let e: u64 = e.parse().map_err(|_| Error::Team(format!("bad UV {uv}")))?;
        let u = users
            .get(uid)
            .ok_or_else(|| Error::Team(format!("user {uid} not loaded")))?;
        let leaf = merkle.lookup_leaf_at(api, uid, At::Seqno(m)).await?;
        let public = leaf
            .public
            .ok_or_else(|| Error::Team(format!("{} not in the Merkle tree at {m}", u.username)))?;
        Ok((uid.to_string(), puk_at(u, e, public.seqno, m)?))
        })
    });
    let lookups: Vec<_> = lookups.collect();
    let got: Vec<Result<(String, Option<u64>)>> = futures_util::stream::iter(lookups)
        .buffered(PARALLELISM)
        .collect()
        .await;
    let mut out = BTreeMap::new();
    for r in got {
        if let (uid, Some(s)) = r? {
            let e = out.entry(uid).or_insert(s);
            *e = (*e).max(s);
        }
    }
    Ok(out)
}

/// A box audit attempt (`attemptLocked` without the rotation): compare the members' PUKs as
/// of their key boxes with their PUKs now. `users` loads users fresh.
pub async fn box_audit(
    api: &crate::api::Api,
    merkle: &Merkle,
    t: &Team,
    my_uv: &str,
    users: &impl UserSource,
) -> Result<BoxResult> {
    if t.open {
        return Ok(BoxResult::NotAttempted("open team"));
    }
    if t.role(my_uv) < Role::Writer {
        return Ok(BoxResult::NotAttempted("role"));
    }
    let g = t.latest_generation();
    let ptk = t
        .ptks
        .get(&g)
        .ok_or_else(|| Error::Team(format!("{}: no key generation {g}", t.id)))?;
    let roots = if ptk.hidden {
        &t.hidden_merkle_roots
    } else {
        &t.merkle_roots
    };
    let at = roots
        .get(&ptk.seqno)
        .ok_or_else(|| Error::Team(format!("{}: no Merkle root for the key's link", t.id)))?
        .seqno;
    if at < CHECKPOINT_SEQNO {
        // Go forces a rotation here; the tree cannot be examined that far back.
        return Ok(BoxResult::NotAttempted("last rotation before the Merkle checkpoint"));
    }
    let past = puk_checkpoints(t, at, true);
    let current_root = merkle.root(api, crate::merkle::FRESHNESS).await?.seqno;
    let current: BTreeMap<String, u64> = past.keys().map(|uv| (uv.clone(), current_root)).collect();
    let uids: std::collections::BTreeSet<&str> =
        past.keys().map(|uv| uv.split_once('%').map_or(uv.as_str(), |x| x.0)).collect();
    let loaded = futures_util::future::try_join_all(uids.iter().map(|u| users.user(u))).await?;
    let loaded: BTreeMap<String, User> = loaded.into_iter().map(|u| (u.uid.clone(), u)).collect();
    let a = summary(api, merkle, &past, &loaded).await?;
    let b = summary(api, merkle, &current, &loaded).await?;
    if a == b {
        return Ok(BoxResult::Verified);
    }
    let mut changed: Vec<String> = a
        .keys()
        .chain(b.keys())
        .filter(|u| a.get(*u) != b.get(*u))
        .cloned()
        .collect();
    changed.dedup();
    Ok(BoxResult::Mismatch(changed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn lid(n: u8) -> LinkId {
        [n; 32]
    }

    /// A tree where the team (head at root 6_000_000) had seqno 1 until 6_500_000, then 2.
    fn tree(links: &[LinkId]) -> impl Fn(u64) -> std::future::Ready<Result<Option<Triple>>> + '_ {
        move |m| {
            std::future::ready(Ok(match m {
                ..6_000_001 => None,
                6_000_001..6_500_000 => Some(Triple {
                    seqno: 1,
                    link_id: links[0],
                }),
                _ => Some(Triple {
                    seqno: 2,
                    link_id: links[1],
                }),
            }))
        }
    }

    fn input(links: &[LinkId], latest: u64) -> AuditInput<'_> {
        AuditInput {
            head_merkle: 6_000_000,
            links,
            hidden: &[],
            latest_merkle: latest,
            now: 1,
        }
    }

    #[tokio::test]
    async fn merkle_audit_probes_and_records() {
        let links = [lid(1), lid(2)];
        let inp = input(&links, 7_000_000);
        assert!(merkle_audit_due(None, &inp).unwrap());
        let (h, r) = merkle_audit(None, &inp, tree(&links)).await;
        r.unwrap();
        let h = h.unwrap();
        assert_eq!(h.audits.len(), 1);
        assert_eq!(h.audits[0].max_chain_seqno, 2);
        assert_eq!(h.tails[&2], hex::encode(lid(2)));
        assert!(!h.post_probes.is_empty() && h.post_probes.len() <= NUM_POST_PROBES);
        assert!(h.post_probes.keys().all(|&m| m >= 6_000_000));
        // Nothing new: not due.
        assert!(!merkle_audit_due(Some(&h), &inp).unwrap());
        // A new link, but the tree barely moved: not due either; once it moved, due.
        let more = [lid(1), lid(2), lid(3)];
        assert!(!merkle_audit_due(Some(&h), &input(&more, 7_000_100)).unwrap());
        assert!(merkle_audit_due(Some(&h), &input(&more, 7_100_000)).unwrap());
        // A chain whose audited tail changed is reported.
        let forked = [lid(1), lid(9), lid(3)];
        assert!(matches!(
            merkle_audit_due(Some(&h), &input(&forked, 7_100_000)),
            Err(AuditFailure::Bad(_))
        ));
    }

    #[tokio::test]
    async fn merkle_audit_catches_forks_and_squatters() {
        let links = [lid(1), lid(2)];
        // The tree shows others a different link 2.
        let other = [lid(1), lid(7)];
        let (h, r) = merkle_audit(None, &input(&links, 7_000_000), tree(&other)).await;
        // Unlucky draws may miss the window after 6_500_000 (1 in 2^20 or so).
        assert!(matches!(r, Err(AuditFailure::Bad(m)) if m.contains("mismatch")));
        assert!(!h.unwrap().post_probes_to_retry.is_empty());
        // The tree is ahead of our chain: a rollback.
        let short = [lid(1)];
        let (_, r) = merkle_audit(None, &input(&short, 7_000_000), tree(&links)).await;
        assert!(matches!(r, Err(AuditFailure::Bad(m)) if m.contains("rollback")));
        // The leaf existed before the team's head.
        let early = |m: u64| {
            std::future::ready(Ok((m > 5_400_000).then_some(Triple {
                seqno: 1,
                link_id: lid(1),
            })))
        };
        let (h, r) = merkle_audit(None, &input(&links, 7_000_000), early).await;
        assert!(matches!(r, Err(AuditFailure::Bad(m)) if m.contains("should not")));
        assert!(!h.unwrap().pre_probes_to_retry.is_empty());
    }

    #[tokio::test]
    async fn merkle_audit_retries_after_transient_errors() {
        let links = [lid(1), lid(2)];
        let fail = Mutex::new(true);
        let flaky = |m: u64| {
            let f = *fail.lock().unwrap();
            let r = if f && m > 6_000_000 {
                Err(Error::Io(std::io::Error::other("down")))
            } else {
                tree(&links)(m).into_inner()
            };
            std::future::ready(r)
        };
        let (h, r) = merkle_audit(None, &input(&links, 7_000_000), &flaky).await;
        assert!(matches!(r, Err(AuditFailure::Transient(_))));
        let h = h.unwrap();
        let retry = h.post_probes_to_retry.clone();
        assert!(!retry.is_empty() && h.audits.is_empty());
        *fail.lock().unwrap() = false;
        let (h, r) = merkle_audit(Some(&h), &input(&links, 7_000_000), &flaky).await;
        r.unwrap();
        let h = h.unwrap();
        assert!(retry.iter().all(|m| h.post_probes.contains_key(m)));
        assert!(h.post_probes_to_retry.is_empty());
    }

    #[test]
    fn probe_schedules() {
        let none = BTreeMap::new();
        assert!(schedule(&none, 10, 9, 0, 20, &[]).is_empty());
        // A range smaller than the probes wanted: each root at most once.
        let s = schedule(&none, 10, 12, 0, 20, &[]);
        assert!(s.len() <= 3 && s.iter().all(|m| (10..=12).contains(m)));
        assert!(s.windows(2).all(|w| w[0] < w[1]));
        let s = schedule(&none, 100, 1_000_000, 0, 20, &[5]);
        assert_eq!(s[0], 5);
    }

    #[test]
    fn puks_at_chain_seqnos() {
        use crate::crypto::Kid;
        use crate::user::PukPublic;
        let kid = |n: u8| Kid::nacl(0x20, &[n; 32]);
        let puk = |seqno| PukPublic {
            generation: 1,
            sig_kid: kid(9),
            enc_kid: kid(9),
            seqno,
            signed_by: kid(9),
        };
        let old = User {
            uid: "u".into(),
            username: "u".into(),
            eldest: Some(kid(1)),
            subchain_start: 1,
            puks: [(1, puk(3)), (2, puk(8))].into(),
            reset_merkle_seqno: Some(6_000_000),
            ..Default::default()
        };
        let u = User {
            eldest: Some(kid(2)),
            subchain_start: 20,
            puks: [(1, puk(21))].into(),
            tail: Some((25, [0; 32])),
            past: vec![old.clone()],
            ..old
        };
        // The old incarnation was reset at root 6_000_000 (even if it reused its eldest key).
        assert_eq!(puk_at(&u, 1, 5, 5_900_000).unwrap(), Some(3));
        assert_eq!(puk_at(&u, 1, 10, 5_900_000).unwrap(), Some(8));
        assert!(puk_at(&u, 1, 2, 5_900_000).is_err());
        // Reset by then: the old incarnation has no key.
        assert_eq!(puk_at(&u, 1, 10, 6_000_000).unwrap(), None);
        assert_eq!(puk_at(&u, 20, 22, 6_100_000).unwrap(), Some(21));
        // A chain position beyond what we loaded: reload first.
        assert!(puk_at(&u, 20, 30, 6_100_000).is_err());
        assert!(puk_at(&u, 7, 22, 6_100_000).is_err());
        // An undated reset is not guessed.
        let mut undated = u.clone();
        undated.past[0].reset_merkle_seqno = None;
        assert!(puk_at(&undated, 1, 5, 5_900_000).is_err());
    }

    #[test]
    fn box_audit_log_schedule() {
        let mut l = BoxAuditLog {
            last_attempt: 1000,
            ..Default::default()
        };
        assert!(!l.due(1000 + BOX_RETRY_INTERVAL));
        assert!(l.due(1000 + BOX_AUDIT_INTERVAL));
        l.failed_attempts = 1;
        assert!(l.due(1000 + BOX_RETRY_INTERVAL));
    }
}
