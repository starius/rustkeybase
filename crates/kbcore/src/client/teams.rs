//! Teams and channels for the GUI and `kbcli` (F5): team info, creating teams, managing
//! members, leaving; browsing, creating, joining and leaving channels; muting and hiding
//! conversations. Built on [`crate::teamops`] and [`crate::channels`].

use super::*;
use crate::channels::{self, TlfConv};
use crate::team::{Role, root_team_id};
use crate::teamops::{self, Change, Loader};
use serde_json::Value as Json;
use futures_util::{Stream, StreamExt, TryStreamExt};

/// Team operations also load every member fresh, so they get more time.
const TEAM_OP_TIMEOUT: Duration = Duration::from_secs(180);
const CHANNEL_METADATA_CONCURRENCY: usize = 4;
const CHANNEL_FINISH_TIMEOUT: Duration = Duration::from_secs(30);

/// The channel creation was acknowledged. A later metadata or description failure
/// must not invite the caller to create the same channel again.
#[derive(Clone, Debug)]
pub struct ChannelCreationOutcome {
    pub id: String,
    pub conversation: Option<ConvSummary>,
    pub warning: Option<String>,
}

/// Metadata scans share a small concurrency bound and retain their input order.
fn channel_metadata<I>(loads: I) -> impl Stream<Item = <I::Item as Future>::Output>
where
    I: IntoIterator,
    I::Item: Future,
{
    futures_util::stream::iter(loads).buffered(CHANNEL_METADATA_CONCURRENCY)
}

/// Once creation has committed, all follow-up failures are partial-success
/// warnings. Each phase has its own bound, outside the creation deadline.
async fn finish_channel_creation(
    id: &[u8],
    description: impl Future<Output = Result<()>>,
    summary: impl Future<Output = Result<ConvSummary>>,
) -> ChannelCreationOutcome {
    let mut warnings = Vec::new();
    if let Err(e) = timed_for("channel description", CHANNEL_FINISH_TIMEOUT, description).await {
        warnings.push(format!("The channel was created, but its description could not be confirmed: {e}. Check the channel settings before retrying the description."));
    }
    let conversation = match timed_for("created channel metadata", CHANNEL_FINISH_TIMEOUT, summary).await {
        Ok(s) => {
            if let Some(e) = &s.error {
                warnings.push(format!("The channel was created, but its metadata could not be verified: {e}. Refresh the inbox to open it."));
            }
            Some(s)
        }
        Err(e) => {
            warnings.push(format!("The channel was created, but its chat could not be loaded: {e}. Refresh the inbox to open it."));
            None
        }
    };
    ChannelCreationOutcome {
        id: hex::encode(id), conversation,
        warning: (!warnings.is_empty()).then(|| warnings.join("\n")),
    }
}

struct CreatedChannel {
    id: Vec<u8>,
    topic: String,
    general: Option<Vec<u8>>,
}

struct CreationNames<'a> {
    online: &'a Online,
    general: Mutex<Option<Vec<u8>>>,
}

impl channels::ChannelNames for CreationNames<'_> {
    /// Duplicate checks must verify every name from the current listing. Reuse
    /// its authenticated #general instead of scanning the team again afterward.
    async fn channel_names(&self, convs: &[Conversation]) -> Result<Vec<String>> {
        let mut loads = Vec::with_capacity(convs.len());
        for conv in convs { loads.push(self.online.channel_meta(conv)); }
        let metadata: Vec<_> = channel_metadata(loads).try_collect().await?;
        let names: Vec<_> = metadata.into_iter().map(|(name, _)| name).collect();
        *self.general.lock().unwrap() = convs.iter().zip(&names)
            .find(|(_, name)| name.as_str() == channels::DEFAULT_TOPIC)
            .map(|(conv, _)| conv.id.clone());
        Ok(names)
    }
}

/// Verification needs one authenticated joined #general, not every channel's
/// metadata. Skip channels we have not joined and stop as soon as it is found.
async fn joined_general<F>(
    convs: Vec<TlfConv>,
    tlfid: &[u8],
    load: impl Fn(TlfConv) -> F,
) -> Option<TlfConv>
where F: Future<Output = (TlfConv, Result<(String, String)>)>,
{
    let metadata = futures_util::stream::iter(convs.into_iter()
        .filter(|c| c.joined() && c.conv.tlfid == tlfid)
        .map(load)).buffer_unordered(CHANNEL_METADATA_CONCURRENCY);
    tokio::pin!(metadata);
    while let Some((c, name)) = metadata.next().await {
        if name.is_ok_and(|(name, _)| name == channels::DEFAULT_TOPIC) {
            return Some(c);
        }
    }
    None
}

/// A member of a team (verified username and role).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamMember {
    pub username: String,
    /// `owner`, `admin`, `writer`, `reader`, `bot` or `restricted_bot`. Channel lists
    /// additionally use `implicit_admin` for a verified admin of an ancestor team.
    pub role: String,
    /// The displayed incarnation and its last verified membership change.
    pub user_version: String,
    pub role_seqno: u64,
}

/// A named team as its info panel shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamInfo {
    pub id: String,
    pub name: String,
    /// The team's description (server data, set by admins).
    pub description: String,
    /// Our role (`none` if we are not a member).
    pub my_role: String,
    /// Members by role (owners first), then name.
    pub members: Vec<TeamMember>,
    /// Subteams named in the team's chain as we see it (full names; `team.sub`).
    pub subteams: Vec<String>,
    /// An admin of an ancestor of this subteam: we may manage it, without being a member.
    pub implicit_admin: bool,
    /// A failed team audit (S4), in the official client's words.
    pub audit_warning: Option<String>,
    /// A membership change of ours did not apply (another change landed first); sending to
    /// the team is paused until it is redone or dismissed.
    pub failed_change: bool,
    /// A membership change of ours is not confirmed yet (sending is paused); "Retry change"
    /// rebuilds it if the server keeps refusing it.
    pub pending_change: bool,
}

impl TeamInfo {
    /// We may add, remove and change members.
    pub fn can_admin(&self) -> bool {
        self.implicit_admin || matches!(self.my_role.as_str(), "owner" | "admin")
    }
}

/// A channel of a team as the channel browser shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelInfo {
    /// Hex conversation id.
    pub conv: String,
    pub name: String,
    /// The channel's description (its newest headline).
    pub headline: String,
    /// We are an active member.
    pub joined: bool,
    /// Last activity (ms).
    pub mtime: i64,
}

fn role_str(r: Role) -> String {
    teamops::role_key(r).to_string()
}

/// Current user-version roles only; channel membership never grants a team role. Ancestor
/// admins can participate in subteam channels without an explicit membership in the subteam.
fn channel_member_roles(team: &Team) -> BTreeMap<String, (Role, bool)> {
    let mut roles: BTreeMap<_, _> = team.members.iter().filter(|(_, role)| **role != Role::None)
        .map(|(uv, role)| (uv.clone(), (*role, false))).collect();
    for (uv, _, _) in team.implicit_admins() { roles.entry(uv).or_insert((Role::Admin, true)); }
    roles
}

/// Keep the user's operation distinct from a generic role assignment while the
/// team write lock, fresh snapshot and any pending change are being settled.
#[derive(Clone, Copy, Debug)]
enum MemberOperation { Add, SetRole, Remove }

struct MemberChange {
    team: String,
    user_version: String,
    expected: Role,
    expected_seqno: Option<u64>,
    role: Role,
    operation: MemberOperation,
}

impl MemberChange {
    fn new(team: &Team, user_version: String, role: Role, operation: MemberOperation) -> Self {
        Self { team: team.id.clone(), expected: team.role(&user_version), expected_seqno: team.last_role_change(&user_version).map(|(seqno, _)| seqno), user_version, role, operation }
    }

    fn displayed(team: &Team, member: &TeamMember, role: Role, operation: MemberOperation) -> Result<Self> {
        Ok(Self {
            team: team.id.clone(), user_version: member.user_version.clone(),
            expected: teamops::parse_role(&member.role)?, expected_seqno: Some(member.role_seqno),
            role, operation,
        })
    }

    /// This is the final admission to the generic membership writer, using the
    /// snapshot obtained after the lock and pending-link reconciliation.
    fn prepare(self, team: &Team) -> Result<Change> {
        let allowed = match self.operation {
            MemberOperation::Add => self.expected == Role::None && self.role != Role::None,
            MemberOperation::SetRole => self.expected != Role::None && self.role != Role::None,
            MemberOperation::Remove => self.expected != Role::None && self.role == Role::None,
        };
        if !allowed || team.id != self.team || team.role(&self.user_version) != self.expected
            || team.last_role_change(&self.user_version).map(|(seqno, _)| seqno) != self.expected_seqno
        {
            return Err(Error::Team("membership changed while this action was prepared; refresh the members and try again".into()));
        }
        Ok(Change { set: [(self.user_version, self.role)].into() })
    }
}

impl teamops::Loader for Online {
    /// Key box recipients are loaded fresh (never from the cache), checked against and added
    /// to the vault's pins.
    async fn fresh_uid(&self, uid: &str) -> Result<User> {
        let u = user::load_user(&self.api, &self.merkle, UserRef::Uid(uid), None).await?;
        let pin = self.store.read(|d| d.user_pins.get(&u.uid).cloned());
        crate::impteam::check_eldest_pin(&u, pin.as_deref())?;
        self.pin_verified_user(&u).await?;
        if !self.user_loaded(&u, true) {
            return Err(client_err("user changed while it was loading; try again"));
        }
        Ok(u)
    }

    async fn fresh_name(&self, username: &str) -> Result<User> {
        crate::impteam::Directory::fresh(self, username).await
    }

    async fn pending(
        &self,
        team_id: &str,
        p: &teamops::Posted,
        payload: &Json,
        intent: &teamops::Intent,
    ) -> Result<()> {
        self.record(team_id, p, payload, intent, false).await
    }

    async fn rejected(&self, team_id: &str, p: &teamops::Posted) -> Result<()> {
        let hash = hex::encode(p.link_id);
        self.store
            .update(|d| Ok(forget_rejected(d, team_id, &hash)))
            .await
    }
}

/// [`Online`] rebuilding an unconfirmed change ("Retry change"): its link is recorded as
/// another attempt at the same seqno, and a refusal drops only that attempt.
struct Retrying<'a>(&'a Online);

impl UserSource for Retrying<'_> {
    async fn user(&self, uid: &str) -> Result<User> {
        self.0.user(uid).await
    }
}

impl teamops::Loader for Retrying<'_> {
    async fn fresh_uid(&self, uid: &str) -> Result<User> {
        self.0.fresh_uid(uid).await
    }

    async fn fresh_name(&self, username: &str) -> Result<User> {
        self.0.fresh_name(username).await
    }

    async fn pending(
        &self,
        team_id: &str,
        p: &teamops::Posted,
        payload: &Json,
        intent: &teamops::Intent,
    ) -> Result<()> {
        self.0.record(team_id, p, payload, intent, true).await
    }

    async fn rejected(&self, team_id: &str, p: &teamops::Posted) -> Result<()> {
        self.0.rejected(team_id, p).await
    }
}

impl Online {
    pub(super) async fn current_team_member(&self, name: &str) -> Result<bool> {
        let t = self.named_team(name, true).await?;
        Ok(join_member(&t, &self.me().user))
    }

    async fn joined_channel_metadata(&self, conv: TlfConv) -> (TlfConv, Result<(String, String)>) {
        let metadata = self.channel_meta(&conv.conv).await;
        (conv, metadata)
    }

    /// A join acknowledgement is not membership: require the current user version on a
    /// freshly verified team chain and an authenticated, joined #general conversation.
    pub(super) async fn joined_team_conversation(&self, name: &str, expected_id: Option<&str>) -> Result<Option<ConvSummary>> {
        let t = self.named_team(name, true).await?;
        if expected_id.is_some_and(|id| id != t.id) {
            return Err(client_err("the verified team does not match the invitation"));
        }
        if !join_member(&t, &self.me().user) { return Ok(None); }
        let tlfid = hex::decode(&t.id).map_err(client_err)?;
        let convs = channels::tlf_conversations(&self.rpc().await?, &tlfid).await?;
        if let Some(c) = joined_general(convs, &tlfid, |c| self.joined_channel_metadata(c)).await {
            let summary = self.summary(&c.conv).await;
            if summary.error.is_none() && !summary.left && summary.name == t.name && summary.is_team
                && summary.channel.as_deref() == Some(channels::DEFAULT_TOPIC)
            {
                return Ok(Some(summary));
            }
        }
        Ok(None)
    }

    async fn record(
        &self,
        team_id: &str,
        p: &teamops::Posted,
        payload: &Json,
        intent: &teamops::Intent,
        retry: bool,
    ) -> Result<()> {
        let pending = crate::vault::PendingLink {
            seqno: p.seqno,
            hash: hex::encode(p.link_id),
            at: unix_now(),
            failed: false,
            payload: serde_json::to_string(payload)?,
            intent: match intent {
                teamops::Intent::Change(m) => Some(m.clone()),
                teamops::Intent::Leave | teamops::Intent::Rotate => None,
            },
            rotate: *intent == teamops::Intent::Rotate,
            retries: vec![],
        };
        let id = team_id.to_string();
        self.store
            .update(move |d| record_pending(d, &id, pending, retry))
            .await?;
        self.invalidate_team(team_id);
        Ok(())
    }

    /// "Retry change": rebuild our unconfirmed change (its original post was refused on
    /// re-send and the chain has not moved) at the same seqno with fresh recipients, boxes and
    /// lease. Both attempts stay recorded; sends stay blocked until the chain shows which one
    /// won. A refusal of the rebuilt one keeps the original barrier.
    /// `team` is a team name or, for any team including implicit ones, its id.
    async fn retry_change(&self, team: &str) -> Result<()> {
        let by_id = crate::team::is_team_id(team);
        let lock = if by_id {
            self.team_lock(team)
        } else {
            self.named_team_lock(team).await?
        };
        let _fence = lock.write().await;
        // Team changes box keys for our per-user key: not while a revocation is unsettled
        // (and none starts until this change is posted).
        let _keys = self.publish_fence().await?;
        let t = if by_id {
            self.refresh_me().await?;
            self.invalidate_team(team);
            self.merkle.expire();
            self.team(team).await?
        } else {
            self.team_for_write(team).await?
        };
        self.rebuild_pending(&t).await
    }

    /// [`Self::retry_change`] with the team's write lock and the publish fence held and `t`
    /// freshly loaded.
    async fn rebuild_pending(&self, t: &Team) -> Result<()> {
        let Some(p) = self.store.read(|d| d.pending_links.get(&t.id).cloned()) else {
            return Err(Error::Team(format!("{} has no unconfirmed change", t.name)));
        };
        if p.failed || t.links.len() as u64 + 1 != p.seqno {
            return Err(Error::Team(format!(
                "{}: the change can't be retried here (it was resolved, or the team moved on)",
                t.name
            )));
        }
        let me = self.me();
        let r = Retrying(self);
        match p.intent {
            None if p.rotate => {
                teamops::rotate(&self.api, &self.merkle, &self.signer(&me), t, &r).await?;
            }
            Some(m) => {
                let change = teamops::Intent::Change(m)
                    .change()?
                    .ok_or_else(|| client_err("bad change"))?;
                teamops::change(&self.api, &self.merkle, &self.signer(&me), t, &r, &change)
                    .await?;
            }
            None => {
                teamops::leave(&self.api, &self.merkle, &self.signer(&me), t, &r).await?;
                self.invalidate_team(&t.id);
                return Ok(());
            }
        }
        self.invalidate_team(&t.id);
        self.merkle.expire();
        let t = self.load_created_team(&t.id).await?;
        self.store.update(|d| pin_team(d, &t)).await?;
        Ok(())
    }
}

fn join_member(team: &Team, user: &User) -> bool {
    team.role(&format!("{}%{}", user.uid, user.subchain_start)) >= Role::Reader
}


/// What to do about our pending team link before a new change, given the length of a fresh,
/// Merkle-anchored chain (which already reconciled it).
#[derive(Debug, PartialEq, Eq)]
enum PendingAction {
    /// None, or proven failed (the user may redo the change).
    Proceed,
    /// Unresolved and the chain ends just before it: re-send this exact post.
    Resend(String),
    /// Unresolved otherwise: wait for the chain.
    Wait,
}

fn pending_action(p: Option<&crate::vault::PendingLink>, chain_len: u64) -> PendingAction {
    match p {
        None => PendingAction::Proceed,
        Some(p) if p.failed => PendingAction::Proceed,
        Some(p) if chain_len + 1 == p.seqno && !p.payload.is_empty() => {
            PendingAction::Resend(p.payload.clone())
        }
        Some(_) => PendingAction::Wait,
    }
}

/// Why an automatic rotation (CLKR, box audit) must not run over our recorded link: a failed
/// change that is not itself a rotation waits for the user to redo or dismiss it.
fn auto_rotation_blocked(p: Option<&crate::vault::PendingLink>) -> Option<&'static str> {
    match p {
        Some(p) if p.failed && !p.rotate => {
            Some("a change of yours did not apply; redo or dismiss it first")
        }
        _ => None,
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl Online {
    fn signer<'a>(&'a self, me: &'a Me) -> crate::impteam::Signer<'a> {
        crate::impteam::Signer {
            me: &me.user,
            sig: &self.keys.sig,
            dh: &self.keys.dh,
        }
    }

    /// A named team by name: from the cache, or loaded fresh (`fresh`, before writing to it).
    async fn named_team(&self, name: &str, fresh: bool) -> Result<Arc<Team>> {
        let (name, id) = self.team_id_of(name).await?;
        if fresh {
            self.invalidate_team(&id);
            self.merkle.expire();
        }
        let t = self.team(&id).await?;
        if t.implicit || t.name != name {
            return Err(Error::Team(format!("team {id} is not named {name:?}")));
        }
        Ok(t)
    }

    /// A team that is fresh enough to write to; reloaded once with newer per-user keys if its
    /// keys cannot be opened yet.
    async fn team_for_write(&self, name: &str) -> Result<Arc<Team>> {
        // A refresh of our own chain first: the links we sign must be by live keys.
        self.refresh_me().await?;
        self.named_team(name, true).await
    }

    /// Channel membership is advertised by the chat server. Every displayed username and
    /// team role is independently checked against the verified user/team chains.
    async fn channel_members(&self, conv_id: &[u8]) -> Result<Vec<TeamMember>> {
        let conv = self.conversation(conv_id).await?;
        if conv.members_type != chat::MEMBERS_TEAM || conv.topic_type != chat::TOPIC_CHAT {
            return Err(client_err("only team chat channels have a channel member list"));
        }
        let mut team = self.conv_team(&conv, 0).await?;
        if team.implicit {
            return Err(client_err("the conversation is not a named-team channel"));
        }
        let uids = channels::participant_uids(&self.rpc().await?, conv_id).await?;
        let mut roles = channel_member_roles(&team);
        let refresh = {
            let known: BTreeSet<_> = roles.keys().filter_map(|uv| uv.split('%').next()).collect();
            uids.iter().any(|uid| !known.contains(uid.as_str()))
        };
        // A newly added channel member may precede the cached team snapshot. Refresh
        // that verified chain once instead of presenting a guessed identity or role.
        if refresh {
            self.invalidate_team(&team.id);
            self.merkle.expire();
            team = self.conv_team(&conv, 0).await?;
            roles = channel_member_roles(&team);
        }
        let known: BTreeSet<_> = roles.keys().filter_map(|uv| uv.split('%').next()).collect();
        let mut members = Vec::new();
        for uid in uids {
            if !known.contains(uid.as_str()) { continue; }
            let user = self.user(&uid).await?;
            let uv = format!("{}%{}", user.uid, user.subchain_start);
            if let Some((role, implicit)) = roles.get(&uv) {
                members.push((*role, user.username, *implicit, uv));
            }
        }
        members.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        Ok(members.into_iter().map(|(role, username, implicit, uv)| TeamMember {
            username, role: if implicit { "implicit_admin".into() } else { role_str(role) },
            role_seqno: team.last_role_change(&uv).map_or(0, |(seqno, _)| seqno), user_version: uv,
        }).collect())
    }

    async fn team_info(&self, name: &str) -> Result<TeamInfo> {
        let t = self.named_team(name, false).await?;
        let me = self.me();
        let my_uv = format!("{}%{}", me.user.uid, me.user.subchain_start);
        let mut members = Vec::new();
        for (uv, role) in &t.members {
            let uid = uv.split('%').next().unwrap_or(uv);
            let username = match t.usernames.get(uid) {
                Some(n) => n.clone(),
                None => self
                    .user(uid)
                    .await
                    .map(|u| u.username)
                    .unwrap_or_else(|_| uid.into()),
            };
            members.push((*role, username, uv.clone()));
        }
        members.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let description = teamops::description(&self.api, &t.id)
            .await
            .unwrap_or_default();
        Ok(TeamInfo {
            id: t.id.clone(),
            name: t.name.clone(),
            description,
            my_role: role_str(t.role(&my_uv)),
            subteams: t.subteams().into_iter().map(|(_, n)| n).collect(),
            implicit_admin: t.implicit_admins().iter().any(|(uv, _, _)| *uv == my_uv),
            audit_warning: self.audit_warning(&t.id),
            failed_change: self
                .store
                .read(|d| d.pending_links.get(&t.id).is_some_and(|p| p.failed)),
            pending_change: self
                .store
                .read(|d| d.pending_links.get(&t.id).is_some_and(|p| !p.failed)),
            members: members
                .into_iter()
                .map(|(r, username, uv)| TeamMember {
                    username,
                    role: role_str(r),
                    role_seqno: t.last_role_change(&uv).map_or(0, |(seqno, _)| seqno), user_version: uv,
                })
                .collect(),
        })
    }

    /// Rotate team `id`'s key (Go's `Team.Rotate`, visible), under the team's write lock, from
    /// a fresh load. With `if_generation`, only if the team is still at most at that generation
    /// (a CLKR request for a generation already rotated past is done). Returns whether a
    /// rotation was posted (and confirmed by a reload).
    pub(super) async fn rotate_team(&self, id: &str, if_generation: Option<u32>) -> Result<bool> {
        let lock = self.team_lock(id);
        let _fence = lock.write().await;
        let _keys = self.publish_fence().await?;
        self.refresh_me().await?;
        self.invalidate_team(id);
        self.merkle.expire();
        let t = self.team(id).await?;
        // A failed change of the user's (e.g. a removal that lost to another link) keeps sends
        // paused until they redo or dismiss it; an automatic rotation must not replace that
        // record (and with it the barrier).
        if let Some(why) = self.store.read(|d| auto_rotation_blocked(d.pending_links.get(id))) {
            return Err(Error::Team(format!("not rotating {}: {why}", t.name)));
        }
        // Our earlier rotation is unconfirmed and can't be re-sent as it was (a recipient's
        // keys changed): rebuild it with fresh recipients at the same seqno, through the same
        // durable record as "Retry change" (by id, so implicit teams too).
        if self.pending_rotation(&t) && self.pending_boxes_stale(&t).await? {
            self.rebuild_pending(&t).await?;
            return Ok(true);
        }
        let t = self.settle_pending(t).await?;
        if if_generation.is_some_and(|g| t.latest_generation() > g) {
            return Ok(false);
        }
        let me = self.me();
        teamops::rotate(&self.api, &self.merkle, &self.signer(&me), &t, self).await?;
        self.invalidate_team(id);
        self.merkle.expire();
        let t = self.load_created_team(id).await?;
        self.store.update(|d| pin_team(d, &t)).await?;
        Ok(true)
    }

    /// Whether our unresolved link for `t` is a rotation that could be rebuilt (the chain ends
    /// just before it).
    fn pending_rotation(&self, t: &Team) -> bool {
        self.store.read(|d| {
            d.pending_links.get(&t.id).is_some_and(|p| {
                p.rotate && !p.failed && p.seqno == t.links.len() as u64 + 1
            })
        })
    }

    /// The member's user version in `t` by verified username.
    async fn member_uv(&self, t: &Team, username: &str) -> Result<String> {
        let u = self
            .fresh_name(username.trim().trim_start_matches('@'))
            .await?;
        let uv = format!("{}%{}", u.uid, u.subchain_start);
        if !t.members.contains_key(&uv) {
            return Err(Error::Team(format!(
                "{} is not a member of {}",
                u.username, t.name
            )));
        }
        Ok(uv)
    }

    async fn change_members(&self, name: &str, change: MemberChange) -> Result<()> {
        // No send to this team boxes or posts (and no other change starts) while we load,
        // check, record and post our link.
        let lock = self.named_team_lock(name).await?;
        let _fence = lock.write().await;
        // Team changes box keys for our per-user key: not while a revocation is unsettled
        // (and none starts until this change is posted).
        let _keys = self.publish_fence().await?;
        self.change_members_locked(name, change).await
    }

    /// [`Self::change_members`] with the team's write lock held.
    async fn change_members_locked(&self, name: &str, change: MemberChange) -> Result<()> {
        let t = self.team_for_write(name).await?;
        let t = self.settle_pending(t).await?;
        let change = change.prepare(&t)?;
        let me = self.me();
        teamops::change(
            &self.api,
            &self.merkle,
            &self.signer(&me),
            &t,
            self,
            &change,
        )
        .await?;
        self.invalidate_team(&t.id);
        self.merkle.expire();
        // Reload: the server's chain must now hold exactly our link.
        let t = self.load_created_team(&t.id).await?;
        self.store.update(|d| pin_team(d, &t)).await?;
        Ok(())
    }

    /// Load a team we just wrote to (the new link needs a moment to reach the Merkle tree)
    /// and settle our pending link: done once the chain holds exactly our link; an error if
    /// another link took its place (our change did not apply) or if it is still unconfirmed.
    async fn load_created_team(&self, id: &str) -> Result<Arc<Team>> {
        let mut attempt = 0;
        loop {
            self.invalidate_team(id);
            let r = self.team(id).await;
            let pending = self.store.read(|d| d.pending_links.get(id).cloned());
            match (r, pending) {
                (Ok(t), None) => {
                    self.store.read(|d| send_barrier(d, &t))?;
                    return Ok(t);
                }
                (Ok(t), Some(p)) if p.failed => {
                    return Err(Error::Team(format!(
                        "your change to {} did not apply: another change to the team landed \
                         first. Check the members and redo it (sending to the team is paused \
                         until you redo or dismiss it)",
                        t.name
                    )));
                }
                (Ok(_) | Err(Error::Merkle(_) | Error::Api { .. }), _) if attempt < 8 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    self.merkle.expire();
                }
                (Ok(t), Some(_)) => {
                    return Err(Error::Team(format!(
                        "your change to {} is not confirmed by the server yet; sending to the \
                         team is paused until it is",
                        t.name
                    )));
                }
                (Err(e), _) => return Err(e),
            }
        }
    }

    /// Settle an earlier change of ours that is still unresolved before starting another (call
    /// with the team's write lock held and `t` freshly loaded, which reconciled it): if its link
    /// is not on the chain and the chain ends just before it, re-send the recorded post (the
    /// same signed link, so it is applied at most once) and reconcile. Only proof from the
    /// chain resolves it: our exact link at its seqno (applied) or another link there (failed);
    /// a re-send that fails or is refused only means "reconcile later". Returns the team to
    /// work on.
    async fn settle_pending(&self, t: Arc<Team>) -> Result<Arc<Team>> {
        let pending = self.store.read(|d| d.pending_links.get(&t.id).cloned());
        let unconfirmed = |e: &dyn std::fmt::Display| {
            Error::Team(format!(
                "an earlier change to {} is not confirmed by the server yet ({e}); try again \
                 shortly",
                t.name
            ))
        };
        let payload = match pending_action(pending.as_ref(), t.links.len() as u64) {
            PendingAction::Proceed => return Ok(t),
            PendingAction::Wait => return Err(unconfirmed(&"waiting for the server")),
            PendingAction::Resend(payload) => payload,
        };
        let payload: Json = serde_json::from_str(&payload)?;
        // Never re-send boxes to keys that are no longer the recipients' current ones (a
        // revoked PUK would get the team key even if the server refused the post).
        if self.boxes_stale(&t, pending.as_ref(), &payload).await? {
            return Err(Error::Team(format!(
                "an earlier change to {} is unconfirmed and a recipient's keys changed since; \
                 not re-sending it. Use Retry change (team {}) to rebuild it with fresh keys",
                t.name, t.id
            )));
        }
        let sent = teamops::repost(&self.api, &payload).await;
        // Whatever the answer, only the chain tells what became of the link.
        self.invalidate_team(&t.id);
        self.merkle.expire();
        let fresh = self.load_created_team(&t.id).await;
        match (fresh, sent) {
            (Ok(t), _) => {
                self.store.update(|d| pin_team(d, &t)).await?;
                Ok(t)
            }
            (Err(e), Ok(())) => Err(e),
            (Err(_), Err(e)) => Err(unconfirmed(&e)),
        }
    }

    /// Whether our recorded post for `t` (if any) boxes keys for a recipient key that is no
    /// longer that recipient's current one.
    async fn pending_boxes_stale(&self, t: &Team) -> Result<bool> {
        let pending = self.store.read(|d| d.pending_links.get(&t.id).cloned());
        let Some(p) = pending.as_ref().filter(|p| !p.payload.is_empty()) else {
            return Ok(false);
        };
        let payload: Json = serde_json::from_str(&p.payload)?;
        self.boxes_stale(t, pending.as_ref(), &payload).await
    }

    async fn boxes_stale(
        &self,
        t: &Team,
        pending: Option<&crate::vault::PendingLink>,
        payload: &Json,
    ) -> Result<bool> {
        let stored = teamops::stored_box_recipients(payload)?;
        if stored.is_empty() {
            return Ok(false);
        }
        let loads = futures_util::future::join_all(stored.keys().map(|u| self.fresh_uid(u)));
        let users: HashMap<String, User> = loads
            .await
            .into_iter()
            .flatten()
            .map(|u| (u.uid.clone(), u))
            .collect();
        let intent = pending.and_then(|p| p.intent.clone()).unwrap_or_default();
        let uvs: BTreeSet<String> = t
            .members
            .keys()
            .cloned()
            .chain(intent.into_keys())
            .chain(teamops::implicit_admin_uvs(t))
            .collect();
        Ok(!teamops::stored_boxes_current(&stored, &users, &uvs))
    }

    /// The team's write lock, by name.
    async fn named_team_lock(&self, name: &str) -> Result<Arc<tokio::sync::RwLock<()>>> {
        Ok(self.team_lock(&self.team_id_of(name).await?.1))
    }

    /// A named team's (normalized) name and id: a root team's id derives from its name, a
    /// subteam's comes from the server, remembered for the session (the loaded team must carry
    /// the name, see [`Self::named_team`]).
    async fn team_id_of(&self, name: &str) -> Result<(String, String)> {
        let parts = crate::team::parse_team_name(name.trim())?;
        let name = parts.join(".");
        if parts.len() == 1 {
            let id = root_team_id(&name, false);
            return Ok((name, id));
        }
        let known = self.subteam_ids.lock().unwrap().get(&name).cloned();
        let id = match known {
            Some(id) => id,
            None => {
                let id = crate::team::subteam_id_of(&self.api, &name).await?;
                self.subteam_ids
                    .lock()
                    .unwrap()
                    .insert(name.clone(), id.clone());
                id
            }
        };
        Ok((name, id))
    }

    /// Forget a change of ours that the chain proves did not apply (another link holds its
    /// seqno), so the team can be used again. An unresolved change cannot be dismissed.
    async fn dismiss_failed_change(&self, name: &str) -> Result<()> {
        let lock = self.named_team_lock(name).await?;
        let _fence = lock.write().await;
        let t = self.named_team(name, true).await?;
        let id = t.id.clone();
        self.store
            .update(move |d| {
                let gone = d.pending_links.get(&id).is_some_and(|p| p.failed);
                if gone {
                    d.pending_links.remove(&id);
                }
                Ok(gone)
            })
            .await?;
        self.invalidate_team(&t.id);
        Ok(())
    }

    async fn add_member(&self, name: &str, username: &str, role: Role) -> Result<()> {
        let u = self
            .fresh_name(username.trim().trim_start_matches('@'))
            .await?;
        let uv = format!("{}%{}", u.uid, u.subchain_start);
        let t = self.named_team(name, false).await?;
        if t.members.contains_key(&uv) {
            return Err(Error::Team(format!(
                "{} is already a member of {}",
                u.username, t.name
            )));
        }
        self.change_members(
            name,
            MemberChange::new(&t, uv, role, MemberOperation::Add),
        )
        .await
    }

    async fn set_role(&self, name: &str, username: &str, role: Role) -> Result<()> {
        let t = self.named_team(name, true).await?;
        let uv = self.member_uv(&t, username).await?;
        if t.role(&uv) == role {
            return Ok(());
        }
        self.change_members(
            name,
            MemberChange::new(&t, uv, role, MemberOperation::SetRole),
        )
        .await
    }

    async fn remove_member(&self, name: &str, username: &str) -> Result<()> {
        let t = self.named_team(name, true).await?;
        let uv = self.member_uv(&t, username).await?;
        self.change_members(
            name,
            MemberChange::new(&t, uv, Role::None, MemberOperation::Remove),
        )
        .await
    }

    async fn change_displayed_member(&self, name: &str, member: &TeamMember, role: Role, operation: MemberOperation) -> Result<()> {
        let team = self.named_team(name, false).await?;
        let change = MemberChange::displayed(&team, member, role, operation)?;
        self.change_members(name, change).await
    }

    async fn leave_team(&self, name: &str) -> Result<()> {
        let me = self.me();
        let my_uv = format!("{}%{}", me.user.uid, me.user.subchain_start);
        let lock = self.named_team_lock(name).await?;
        let _fence = lock.write().await;
        // Team changes box keys for our per-user key: not while a revocation is unsettled
        // (and none starts until this change is posted).
        let _keys = self.publish_fence().await?;
        let t = self.team_for_write(name).await?;
        let t = self.settle_pending(t).await?;
        if t.role(&my_uv) == Role::None {
            return Err(Error::Team(format!(
                "you are not a member of {} (implicit admins cannot leave a subteam)",
                t.name
            )));
        }
        // Admins and owners step down to writer first (`downgradeIfOwnerOrAdmin`).
        let t = if t.role(&my_uv) >= Role::Admin {
            self.change_members_locked(
                name,
                MemberChange::new(&t, my_uv, Role::Writer, MemberOperation::SetRole),
            )
            .await?;
            self.team_for_write(name).await?
        } else {
            t
        };
        teamops::leave(&self.api, &self.merkle, &self.signer(&me), &t, self).await?;
        self.invalidate_team(&t.id);
        self.merkle.expire();
        Ok(())
    }

    /// Create team `name`, its #general channel and the "created the team" message.
    async fn create_team(&self, name: &str) -> Result<ConvSummary> {
        let name = teamops::check_team_name(name)?;
        let _keys = self.publish_fence().await?;
        self.refresh_me().await?;
        let me = self.me();
        let id = teamops::create_team(&self.api, &self.merkle, &self.signer(&me), &name).await?;
        let t = self.load_created_team(&id).await?;
        self.store.update(|d| pin_team(d, &t)).await?;
        let general = self
            .create_channel_in(&t, channels::DEFAULT_TOPIC, "")
            .await?.id;
        let body = channels::system_create_team(&t.name, &me.user.username);
        // Best effort, as Go's `SendTeamChatCreateMessage`.
        if let Err(e) = self.post_body(&general, chat::MT_SYSTEM, body).await {
            crate::log::failed(module_path!(), "team creation system message", &e);
        }
        let conv = self.refresh_conversation(&general).await?;
        let s = self.summary(&conv).await;
        self.emit(Event::ConvUpdated(s.clone()));
        Ok(s)
    }

    /// Post a message of our own (join, leave, headline, system) into a conversation.
    async fn post_body(&self, conv_id: &[u8], typ: i64, body: Value) -> Result<Item> {
        let (conv, u) = self.recent(conv_id).await?;
        let draft = chat::Draft {
            typ,
            body,
            supersedes: 0,
            deletes: vec![],
            mentions: vec![],
            channel: chat::CHANNEL_MENTION_NONE,
            bot_uid: None,
        };
        let outbox: [u8; 16] = crate::crypto::random_bytes();
        let item = self.post(&conv, &u, &outbox, draft, None).await?;
        self.remember(
            conv_id,
            &Unboxed {
                items: vec![item.clone()],
                team: u.team,
                users: u.users,
            },
            false,
        );
        Ok(item)
    }

    /// The team's channels with their verified names and headlines.
    /// A channel's verified name (newest METADATA) and description (newest HEADLINE). Fails if
    /// the name cannot be verified.
    async fn channel_meta(&self, conv: &Conversation) -> Result<(String, String)> {
        let newest = |typ: i64| {
            conv.summaries
                .iter()
                .filter(|s| s.typ == typ)
                .map(|s| s.msg_id)
                .max()
        };
        let meta = newest(chat::MT_METADATA)
            .ok_or_else(|| client_err(format!("channel {} has no name", conv.id_hex())))?;
        let ids: Vec<u64> = [Some(meta), newest(chat::MT_HEADLINE)]
            .into_iter()
            .flatten()
            .collect();
        let boxed = chat::get_messages(&self.rpc().await?, &conv.id, &ids).await?;
        let u = self.unbox(conv, &boxed).await?;
        let (mut name, mut headline) = (None, String::new());
        for it in u.items {
            match (it.id, it.msg.map(|m| m.body)) {
                (id, Ok(Body::Metadata { title })) if id == meta => name = Some(title),
                (_, Ok(Body::Headline { headline: h })) => headline = h,
                (id, Err(e)) if id == meta => {
                    return Err(client_err(format!(
                        "channel {}: name not verified: {e}",
                        conv.id_hex()
                    )));
                }
                _ => {}
            }
        }
        let name = name
            .ok_or_else(|| client_err(format!("channel {}: name not verified", conv.id_hex())))?;
        Ok((name, headline))
    }

    /// The team's channels with their verified names and headlines (empty if unverifiable).
    async fn channel_list(&self, t: &Team) -> Result<Vec<(TlfConv, String, String)>> {
        let tlfid = hex::decode(&t.id).map_err(client_err)?;
        let convs = channels::tlf_conversations(&self.rpc().await?, &tlfid).await?;
        let mut out: Vec<_> = channel_metadata(convs.into_iter().map(|c| async move {
            let (name, headline) = self.channel_meta(&c.conv).await.unwrap_or_default();
            (c, name, headline)
        })).collect().await;
        out.sort_by(|a, b| {
            (a.1 != channels::DEFAULT_TOPIC, &a.1).cmp(&(b.1 != channels::DEFAULT_TOPIC, &b.1))
        });
        Ok(out)
    }

    async fn channels(&self, name: &str) -> Result<Vec<ChannelInfo>> {
        let t = self.named_team(name, false).await?;
        Ok(self
            .channel_list(&t)
            .await?
            .into_iter()
            .map(|(c, name, headline)| ChannelInfo {
                conv: c.conv.id_hex(),
                joined: c.joined(),
                mtime: c.conv.mtime,
                name,
                headline,
            })
            .collect())
    }

    /// Commit channel `topic` in `t` (we are its first member). All optional
    /// posts and metadata readback happen after the creation deadline.
    async fn create_channel_in(&self, t: &Team, topic: &str, description: &str) -> Result<CreatedChannel> {
        let topic = channels::check_topic_name(topic)?;
        if description.chars().count() > channels::HEADLINE_MAX {
            return Err(Error::Team("the description is too long".into()));
        }
        let me = self.me();
        let sender = chat::Sender {
            user: &me.user,
            device_id: &self.device_id,
            signer: &self.keys.sig,
            merkle: &self.merkle,
        };
        let rpc = self.rpc().await?;
        // The METADATA first message is boxed with the team key: same fence as sends.
        let lock = self.team_lock(&t.id);
        let fence = lock.read().await;
        self.store.read(|d| send_barrier(d, t))?;
        let names = CreationNames { online: self, general: Mutex::new(None) };
        let id = channels::new_team_conversation(&rpc, &self.api, t, &sender, &topic, &names).await?;
        drop(fence);
        let general = names.general.into_inner().unwrap();
        Ok(CreatedChannel { id, topic, general })
    }

    async fn create_channel(
        &self,
        team: &str,
        topic: &str,
        description: &str,
    ) -> Result<CreatedChannel> {
        let t = self.named_team(team, true).await?;
        self.create_channel_in(&t, topic, description).await
    }

    /// Optional messages do not gate returning the confirmed creation outcome.
    /// This runs under the originating session's cancellation guard.
    async fn channel_announcements(&self, created: CreatedChannel) -> Result<()> {
        if created.topic == channels::DEFAULT_TOPIC { return Ok(()); }
        if let Err(e) = self.post_body(&created.id, chat::MT_JOIN, channels::join_body()).await {
            crate::log::failed(module_path!(), "channel join message", &e);
        }
        if let Some(general) = created.general {
            let body = channels::system_new_channel(&self.me().user.username, &created.topic, &created.id);
            self.post_body(&general, chat::MT_SYSTEM, body).await?;
        }
        Ok(())
    }

    async fn join_channel(&self, conv_id: &[u8]) -> Result<ConvSummary> {
        channels::join(&self.rpc().await?, conv_id).await?;
        let conv = self.refresh_conversation(conv_id).await?;
        if conv.member_status != channels::MEMBER_ACTIVE {
            return Err(client_err("the server did not let us join"));
        }
        let _ = self
            .post_body(conv_id, chat::MT_JOIN, channels::join_body())
            .await;
        let conv = self.refresh_conversation(conv_id).await?;
        let s = self.summary(&conv).await;
        self.emit(Event::ConvUpdated(s.clone()));
        Ok(s)
    }

    /// Leave a channel: as a member by posting a LEAVE message, else `leaveConversation`
    /// (Go's `LeaveConversation`). #general cannot be left.
    async fn leave_conversation(&self, conv_id: &[u8]) -> Result<()> {
        let conv = self.refresh_conversation(conv_id).await?;
        if conv.members_type != chat::MEMBERS_TEAM {
            return Err(client_err(
                "only team channels can be left; hide this conversation instead",
            ));
        }
        let mut s = self.summary(&conv).await;
        if s.channel.as_deref() == Some(channels::DEFAULT_TOPIC) {
            return Err(client_err(
                "you can't leave #general; leave the team instead",
            ));
        }
        if conv.member_status == channels::MEMBER_ACTIVE {
            self.post_body(conv_id, chat::MT_LEAVE, channels::leave_body())
                .await?;
        } else {
            channels::leave_remote(&self.rpc().await?, conv_id).await?;
        }
        if let Ok(c) = self.refresh_conversation(conv_id).await {
            s = self.summary(&c).await;
        }
        s.left = true;
        self.emit(Event::ConvUpdated(s));
        Ok(())
    }

    async fn set_status(&self, conv_id: &[u8], status: i64) -> Result<ConvSummary> {
        channels::set_status(&self.rpc().await?, conv_id, status).await?;
        let conv = self.refresh_conversation(conv_id).await?;
        let s = self.summary(&conv).await;
        self.emit(Event::ConvMetadataUpdated(s.clone()));
        Ok(s)
    }

    async fn set_headline(&self, conv_id: &[u8], text: &str) -> Result<ConvSummary> {
        if text.chars().count() > channels::HEADLINE_MAX {
            return Err(Error::Team("the description is too long".into()));
        }
        self.post_body(
            conv_id,
            chat::MT_HEADLINE,
            channels::headline_body(text.trim()),
        )
        .await?;
        let conv = self.refresh_conversation(conv_id).await?;
        let s = self.summary(&conv).await;
        self.emit(Event::ConvMetadataUpdated(s.clone()));
        Ok(s)
    }
}

impl Client {
    async fn team_op<T>(&self, what: &str, f: impl AsyncFnOnce(&Online) -> Result<T>) -> Result<T> {
        let o = self.online().await?;
        o.guard(timed_for(what, TEAM_OP_TIMEOUT, f(&o))).await
    }

    /// The members, roles and description of named team `name`.
    pub async fn team_info(&self, name: &str) -> Result<TeamInfo> {
        self.team_op("team", async |o| o.team_info(name).await)
            .await
    }

    /// The current members of a named-team channel. The server advertises channel
    /// membership; usernames and team roles are verified before being returned.
    pub async fn channel_members(&self, conv: &str) -> Result<Vec<TeamMember>> {
        let id = hex::decode(conv).map_err(client_err)?;
        if id.len() != 32 { return Err(client_err("invalid channel conversation id")); }
        self.team_op("channel members", async |o| o.channel_members(&id).await).await
    }

    /// Rotate a team's key now (a visible `team.rotate_key`; writers and up), as the official
    /// client does for a key rotation request or a failed box audit.
    pub async fn rotate_team_key(&self, name: &str) -> Result<()> {
        self.team_op("rotate", async |o| {
            let t = o.named_team(name, true).await?;
            o.rotate_team(&t.id, None).await.map(drop)
        })
        .await
    }

    /// Run the team's audits now (as the background auditor would, if due; with `force`, a
    /// Merkle audit and a box audit regardless of their schedule) and return their state.
    pub async fn audit_team(&self, name: &str, force: bool) -> Result<super::TeamAudits> {
        self.team_op("audit", async |o| {
            let t = o.named_team(name, true).await?;
            o.audit_now(&t, force).await
        })
        .await
    }

    /// Create team `name` with us as its owner, and its #general channel (returned).
    pub async fn create_team(&self, name: &str) -> Result<ConvSummary> {
        self.team_op("create team", async |o| o.create_team(name).await)
            .await
    }

    /// Add `username` to team `team` as `role` (`owner`, `admin`, `writer`, `reader`).
    pub async fn add_member(&self, team: &str, username: &str, role: &str) -> Result<()> {
        let role = teamops::parse_role(role)?;
        self.team_op("add member", async |o| {
            o.add_member(team, username, role).await
        })
        .await
    }

    /// Remove `username` from team `team`, rotating the team key.
    pub async fn remove_member(&self, team: &str, username: &str) -> Result<()> {
        self.team_op("remove member", async |o| {
            o.remove_member(team, username).await
        })
        .await
    }

    /// Change the role of member `username` of `team`.
    pub async fn set_role(&self, team: &str, username: &str, role: &str) -> Result<()> {
        let role = teamops::parse_role(role)?;
        self.team_op("change role", async |o| {
            o.set_role(team, username, role).await
        })
        .await
    }

    /// Change the displayed membership only if that incarnation and role-change
    /// sequence still match the final verified snapshot under the team's write lock.
    pub async fn set_role_if_unchanged(&self, team: &str, member: &TeamMember, role: &str) -> Result<()> {
        let role = teamops::parse_role(role)?;
        self.team_op("change role", async |o| {
            o.change_displayed_member(team, member, role, MemberOperation::SetRole).await
        }).await
    }

    /// Remove exactly the membership the user reviewed, rotating the team key.
    pub async fn remove_member_if_unchanged(&self, team: &str, member: &TeamMember) -> Result<()> {
        self.team_op("remove member", async |o| {
            o.change_displayed_member(team, member, Role::None, MemberOperation::Remove).await
        }).await
    }

    /// Forget a membership change of ours that did not apply (see [`TeamInfo::failed_change`]).
    pub async fn dismiss_failed_change(&self, team: &str) -> Result<()> {
        self.team_op("dismiss change", async |o| {
            o.dismiss_failed_change(team).await
        })
        .await
    }

    /// Rebuild our unconfirmed membership change of `team` (see [`TeamInfo::pending_change`])
    /// with fresh recipients, boxes and lease at the same point of the chain. `team` is a name
    /// or a team id (implicit teams have only the latter).
    pub async fn retry_change(&self, team: &str) -> Result<()> {
        self.team_op("retry change", async |o| o.retry_change(team).await)
            .await
    }

    /// Leave team `team` (stepping down to writer first if we are an admin or owner).
    pub async fn leave_team(&self, team: &str) -> Result<()> {
        self.team_op("leave team", async |o| o.leave_team(team).await)
            .await
    }

    /// Set the team's description (admins).
    pub async fn set_team_description(&self, team: &str, text: &str) -> Result<()> {
        self.team_op("team description", async |o| {
            let t = o.named_team(team, false).await?;
            teamops::set_description(&o.api, &t.id, text).await
        })
        .await
    }

    /// The channels of named team `team`.
    pub async fn channels(&self, team: &str) -> Result<Vec<ChannelInfo>> {
        self.team_op("channels", async |o| o.channels(team).await)
            .await
    }

    /// Create channel `name` of `team` with an optional description. Once the
    /// creation is acknowledged, return its ID and any follow-up warning.
    pub async fn create_channel(
        &self,
        team: &str,
        name: &str,
        description: &str,
    ) -> Result<ChannelCreationOutcome> {
        let o = self.online().await?;
        let created = o.guard(timed_for("create channel", TEAM_OP_TIMEOUT,
            o.create_channel(team, name, description))).await?;
        let outcome = o.guard(async {
            Ok(finish_channel_creation(&created.id, async {
                if !description.trim().is_empty() {
                    o.post_body(&created.id, chat::MT_HEADLINE,
                        channels::headline_body(description.trim())).await?;
                }
                Ok(())
            }, async {
                let conv = o.refresh_conversation(&created.id).await?;
                Ok(o.summary(&conv).await)
            }).await)
        }).await?;
        if let Some(summary) = &outcome.conversation {
            o.emit(Event::ConvUpdated(summary.clone()));
        }
        o.guard(async {
            if let Err(e) = timed_for("channel announcements", CHANNEL_FINISH_TIMEOUT,
                o.channel_announcements(created)).await {
                crate::log::failed(module_path!(), "channel announcements", &e);
            }
            Ok(())
        }).await?;
        Ok(outcome)
    }

    /// Join a channel (hex conversation id from [`Client::channels`]).
    pub async fn join_channel(&self, conv: &str) -> Result<ConvSummary> {
        let id = hex::decode(conv).map_err(client_err)?;
        self.team_op("join channel", async |o| o.join_channel(&id).await)
            .await
    }

    /// Leave a team channel.
    pub async fn leave_conversation(&self, conv: &str) -> Result<()> {
        let id = hex::decode(conv).map_err(client_err)?;
        self.team_op("leave channel", async |o| o.leave_conversation(&id).await)
            .await
    }

    /// Mute (no notifications) or unmute a conversation.
    pub async fn set_muted(&self, conv: &str, muted: bool) -> Result<ConvSummary> {
        let id = hex::decode(conv).map_err(client_err)?;
        let status = if muted {
            channels::STATUS_MUTED
        } else {
            channels::STATUS_UNFILED
        };
        self.team_op("mute", async |o| o.set_status(&id, status).await)
            .await
    }

    /// Hide a conversation from the inbox (until there is new activity), or unhide it.
    pub async fn set_hidden(&self, conv: &str, hidden: bool) -> Result<ConvSummary> {
        let id = hex::decode(conv).map_err(client_err)?;
        let status = if hidden {
            channels::STATUS_IGNORED
        } else {
            channels::STATUS_UNFILED
        };
        self.team_op("hide", async |o| o.set_status(&id, status).await)
            .await
    }

    /// Set a channel's description (its headline).
    pub async fn set_headline(&self, conv: &str, text: &str) -> Result<ConvSummary> {
        let id = hex::decode(conv).map_err(client_err)?;
        self.team_op("channel description", async |o| {
            o.set_headline(&id, text).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::PendingLink;

    fn pending(seqno: u64, failed: bool, payload: &str) -> PendingLink {
        PendingLink {
            seqno,
            hash: hex::encode([seqno as u8; 32]),
            at: 0,
            failed,
            payload: payload.into(),
            ..Default::default()
        }
    }

    #[test]
    fn automatic_rotations_keep_a_failed_changes_barrier() {
        assert_eq!(auto_rotation_blocked(None), None);
        // A failed removal (or leave) stays for the user to redo or dismiss.
        let mut removal = pending(5, true, "{}");
        removal.intent = Some([("u%1".to_string(), "none".to_string())].into());
        assert!(auto_rotation_blocked(Some(&removal)).is_some());
        assert!(auto_rotation_blocked(Some(&pending(5, true, "{}"))).is_some());
        // An unresolved change is settled as usual; a failed rotation may be redone.
        assert_eq!(auto_rotation_blocked(Some(&pending(5, false, "{}"))), None);
        let mut rotation = pending(5, true, "{}");
        rotation.rotate = true;
        assert_eq!(auto_rotation_blocked(Some(&rotation)), None);
    }

    #[test]
    fn resend_only_the_recorded_post_and_only_from_the_seqno_before_it() {
        assert_eq!(pending_action(None, 4), PendingAction::Proceed);
        assert_eq!(
            pending_action(Some(&pending(5, true, "{}")), 4),
            PendingAction::Proceed
        );
        // Unresolved, chain ends just before it: the exact recorded body is re-sent.
        assert_eq!(
            pending_action(Some(&pending(5, false, r#"{"sigs":[1]}"#)), 4),
            PendingAction::Resend(r#"{"sigs":[1]}"#.into())
        );
        // Nothing recorded to re-send, or the chain is not where the link fits: wait.
        assert_eq!(
            pending_action(Some(&pending(5, false, "")), 4),
            PendingAction::Wait
        );
        assert_eq!(
            pending_action(Some(&pending(5, false, "{}")), 2),
            PendingAction::Wait
        );
    }

    #[test]
    fn a_refused_resend_or_short_chain_never_clears_the_barrier() {
        let mut d = VaultState::default();
        d.pending_links.insert("t".into(), pending(3, false, "{}"));
        let mut t = Team::default();
        t.id = "t".into();
        t.links = vec![[1; 32], [2; 32]];
        // After a refused re-send, the chain still ends before the link: nothing resolves.
        assert!(!reconcile_pending(&mut d, &t));
        assert!(d.pending_links.contains_key("t"));
        assert!(send_barrier(&d, &t).is_err());
        assert_eq!(
            pending_action(d.pending_links.get("t"), 2),
            PendingAction::Resend("{}".into())
        );
        // Proof by our exact link resolves it.
        t.links.push([3; 32]);
        assert!(reconcile_pending(&mut d, &t));
        assert!(send_barrier(&d, &t).is_ok());
    }

    #[test]
    fn retries_add_attempts_and_either_attempt_resolves() {
        let mut d = VaultState::default();
        let first = pending(3, false, "{original}");
        assert!(record_pending(&mut d, "t", first.clone(), false).unwrap());
        // A second first attempt is refused while this one is unresolved.
        assert!(record_pending(&mut d, "t", pending(3, false, "{x}"), false).is_err());
        // A retry at another seqno is refused; at the same seqno it is added.
        assert!(record_pending(&mut d, "t", pending(4, false, "{r}"), true).is_err());
        let mut retry = pending(3, false, "{retry}");
        retry.hash = hex::encode([0xaa_u8; 32]);
        assert!(record_pending(&mut d, "t", retry.clone(), true).unwrap());
        assert_eq!(d.pending_links["t"].retries.len(), 1);
        // A refused retry drops only itself: the original barrier stays.
        assert!(forget_rejected(&mut d, "t", &retry.hash));
        assert!(d.pending_links["t"].retries.is_empty());
        assert_eq!(d.pending_links["t"].hash, first.hash);
        // While a retry is recorded, a refusal of the original keeps everything.
        assert!(record_pending(&mut d, "t", retry.clone(), true).unwrap());
        assert!(!forget_rejected(&mut d, "t", &first.hash));
        assert!(d.pending_links.contains_key("t"));

        let mut t = Team::default();
        t.id = "t".into();
        t.links = vec![[1; 32], [2; 32]];
        assert!(send_barrier(&d, &t).is_err());
        // The chain holds the retry: resolved as applied, sends allowed.
        let mut won = Team::default();
        won.id = "t".into();
        won.links = vec![[1; 32], [2; 32], [0xaa; 32]];
        assert!(send_barrier(&d, &won).is_ok());
        let mut d2 = d.clone();
        assert!(reconcile_pending(&mut d2, &won));
        assert!(!d2.pending_links.contains_key("t"));
        // The chain holds the original: also resolved as applied.
        let mut orig = Team::default();
        orig.id = "t".into();
        orig.links = vec![[1; 32], [2; 32], [3; 32]];
        let mut d3 = d.clone();
        assert!(reconcile_pending(&mut d3, &orig));
        assert!(!d3.pending_links.contains_key("t"));
        // Neither: failed, sends stay blocked.
        let mut other = Team::default();
        other.id = "t".into();
        other.links = vec![[1; 32], [2; 32], [0x77; 32]];
        assert!(reconcile_pending(&mut d, &other));
        assert!(d.pending_links["t"].failed);
        assert!(send_barrier(&d, &other).is_err());
    }

    #[test]
    fn membership_intent_survives_reload_and_pending_settlement() {
        fn snapshot(role: Role) -> Team {
            let mut team = Team::default();
            team.id = "same-team".into();
            if role != Role::None { team.members.insert("bob%1".into(), role); }
            team
        }
        let writer = snapshot(Role::Writer);
        let absent = snapshot(Role::None);
        let reader = snapshot(Role::Reader);
        // A SetRole selected on the old snapshot must never turn into Add after
        // another administrator's removal is seen by the final locked reload.
        let selected = MemberChange::new(&writer, "bob%1".into(), Role::Reader, MemberOperation::SetRole);
        assert!(selected.prepare(&absent).is_err());
        let selected = MemberChange::new(&absent, "bob%1".into(), Role::Reader, MemberOperation::Add);
        assert!(selected.prepare(&writer).is_err(), "Add must not change a concurrently joined member's role");
        let selected = MemberChange::new(&writer, "bob%1".into(), Role::None, MemberOperation::Remove);
        assert!(selected.prepare(&reader).is_err(), "a newly changed membership must be reviewed again");
        let selected = MemberChange::new(&writer, "bob%1".into(), Role::Reader, MemberOperation::SetRole);
        assert_eq!(selected.prepare(&writer).unwrap().set["bob%1"], Role::Reader);
        let selected = MemberChange::new(&absent, "bob%1".into(), Role::Writer, MemberOperation::Add);
        assert_eq!(selected.prepare(&absent).unwrap().set["bob%1"], Role::Writer);
        let mut other = snapshot(Role::Writer);
        other.id = "different-team".into();
        let selected = MemberChange::new(&writer, "bob%1".into(), Role::Reader, MemberOperation::SetRole);
        assert!(selected.prepare(&other).is_err());
    }

    #[test]
    fn displayed_membership_must_precede_both_backend_snapshots() {
        let mut team = Team::default();
        team.id = "same-team".into();
        team.set_test_role("bob%1", Role::Admin, 3);
        let displayed = TeamMember {
            username: "bob".into(), role: "admin".into(), user_version: "bob%1".into(), role_seqno: 3,
        };
        // Bob is demoted before the first lookup: both backend reads agree on
        // reader, but Alice's intended demotion to writer must not promote him.
        team.set_test_role("bob%1", Role::Reader, 4);
        let selected = MemberChange::displayed(&team, &displayed, Role::Writer, MemberOperation::SetRole).unwrap();
        assert!(selected.prepare(&team).is_err());
        // A remove/re-add restoring the old role must also require review.
        team.set_test_role("bob%1", Role::None, 5);
        team.set_test_role("bob%1", Role::Admin, 6);
        let selected = MemberChange::displayed(&team, &displayed, Role::None, MemberOperation::Remove).unwrap();
        assert!(selected.prepare(&team).is_err());
        let current = TeamMember { role_seqno: 6, ..displayed.clone() };
        let selected = MemberChange::displayed(&team, &current, Role::Writer, MemberOperation::SetRole).unwrap();
        assert_eq!(selected.prepare(&team).unwrap().set["bob%1"], Role::Writer);
        // Resetting the same username does not transfer authorization to its new UV.
        team.members.remove("bob%1");
        team.members.insert("bob%2".into(), Role::Admin);
        let selected = MemberChange::displayed(&team, &current, Role::None, MemberOperation::Remove).unwrap();
        assert!(selected.prepare(&team).is_err());
    }

    #[test]
    fn intents_round_trip() {
        let c = Change {
            set: [
                ("a%1".to_string(), Role::None),
                ("b%1".to_string(), Role::Admin),
            ]
            .into(),
        };
        let i = teamops::Intent::of(&c);
        assert_eq!(i.change().unwrap().unwrap().set, c.set);
        assert!(teamops::Intent::Leave.change().unwrap().is_none());
    }
}

#[cfg(test)]
mod join_tests {
    use super::*;

    #[test]
    fn join_membership_requires_the_current_uid_and_incarnation() {
        let mut team = Team::default();
        let mut me = User { uid: "aa".repeat(16), subchain_start: 2, ..Default::default() };
        team.members.insert(format!("{}%1", me.uid), Role::Writer);
        assert!(!join_member(&team, &me));
        for role in [Role::None, Role::RestrictedBot, Role::Bot, Role::Reader, Role::Writer, Role::Admin, Role::Owner] {
            team.members.insert(format!("{}%2", me.uid), role);
            assert_eq!(join_member(&team, &me), role >= Role::Reader, "{role:?}");
        }
        me.uid = "bb".repeat(16);
        assert!(!join_member(&team, &me));
    }
}


#[cfg(test)]
mod channel_members_tests {
    use super::*;

    #[test]
    fn channel_membership_cannot_create_a_role_or_follow_an_old_user_incarnation() {
        let mut parent = Team::default();
        parent.members.insert("parent_admin%2".into(), Role::Admin);
        parent.members.insert("parent_reader%1".into(), Role::Reader);
        let mut team = Team::default();
        team.members.insert("writer%3".into(), Role::Writer);
        team.members.insert("removed%1".into(), Role::None);
        team.ancestors.push(Arc::new(parent));
        let roles = channel_member_roles(&team);
        assert_eq!(roles.get("writer%3"), Some(&(Role::Writer, false)));
        assert_eq!(roles.get("parent_admin%2"), Some(&(Role::Admin, true)));
        assert!(!roles.contains_key("writer%4"), "an account reset does not inherit the old membership");
        assert!(!roles.contains_key("removed%1"));
        assert!(!roles.contains_key("server_advertised_stranger%1"));
        assert!(!roles.contains_key("parent_reader%1"), "parent readers are not implicit subteam admins");
    }
}


#[cfg(test)]
mod channel_creation_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(start_paused = true)]
    async fn team_metadata_scans_are_concurrent_but_bounded() {
        let active = AtomicUsize::new(0);
        let maximum = AtomicUsize::new(0);
        let started = tokio::time::Instant::now();
        let names: Vec<_> = channel_metadata((0..200).map(|id| {
            let (active, maximum) = (&active, &maximum);
            async move {
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                maximum.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(500)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                id
            }
        })).collect().await;
        assert_eq!(names, (0..200).collect::<Vec<_>>(), "duplicate checks retain listing order");
        assert_eq!(maximum.load(Ordering::SeqCst), CHANNEL_METADATA_CONCURRENCY);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(started.elapsed(), Duration::from_secs(25));
    }

    fn channel(id: u8, joined: bool) -> TlfConv {
        TlfConv {
            reader: joined,
            conv: Conversation {
                id: vec![id; 32], tlfid: vec![7; 16], topic_type: chat::TOPIC_CHAT,
                topic_id: vec![], members_type: chat::MEMBERS_TEAM,
                visibility: chat::VISIBILITY_PRIVATE, status: 0,
                notifications: Default::default(), member_status: channels::MEMBER_ACTIVE,
                read_msgid: 0, max_msgid: 1, mtime: 0, version: 0, summaries: vec![],
                reset_uids: vec![], finalized_by: None, supersedes: vec![],
                superseded_by: vec![], retention: Default::default(), expunge_upto: 0,
            },
        }
    }

    #[tokio::test(start_paused = true)]
    async fn join_verification_stops_at_authenticated_joined_general() {
        let mut wrong_team = channel(250, true);
        wrong_team.conv.tlfid = vec![8; 16];
        let mut channels = vec![channel(0, false), wrong_team];
        channels.extend((1..=200).map(|id| channel(id, true)));
        let calls = AtomicUsize::new(0);
        let found = tokio::time::timeout(Duration::from_secs(1), joined_general(
            channels, &[7; 16], |c| {
                let calls = &calls;
                async move {
                    assert!(!matches!(c.conv.id[0], 0 | 250), "unjoined/foreign channels are not metadata candidates");
                    calls.fetch_add(1, Ordering::SeqCst);
                    let name = if c.conv.id[0] == 2 { Ok((channels::DEFAULT_TOPIC.into(), String::new())) }
                        else { std::future::pending::<Result<(String, String)>>().await };
                    (c, name)
                }
            },
        )).await.expect("unrelated metadata must not delay the required #general").unwrap();
        assert_eq!(found.conv.id, vec![2; 32]);
        assert!(calls.load(Ordering::SeqCst) <= CHANNEL_METADATA_CONCURRENCY);
    }

    #[tokio::test(start_paused = true)]
    async fn acknowledged_channel_creation_survives_followup_failure_and_timeout() {
        let outcome = finish_channel_creation(&[3; 32],
            std::future::pending::<Result<()>>(),
            async { Err(client_err("metadata unavailable")) },
        ).await;
        assert_eq!(outcome.id, hex::encode([3; 32]));
        assert!(outcome.conversation.is_none());
        let warning = outcome.warning.unwrap();
        assert!(warning.contains("channel was created") && warning.contains("description"));
        assert!(warning.contains("timed out") && warning.contains("metadata unavailable"));
    }
}
