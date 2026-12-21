//! Explicit team access requests and modern Seitan v3 invite-link acceptance.
//!
//! Protocol: keybase/client c0489b55f880fc64bf59108a996a359071d57b8b,
//! go/teams/{service_helper,seitan,seitan_v2,seitan_invitelink,seitan_invite_helper}.go.
//! Invitation secrets stay local; the API receives only the derived public invite id and
//! an acceptance key bound to our user incarnation and time. No automatic retries.

use super::*;
use crate::msgpack::{self, Value, map};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha512;
use std::fmt;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const PREFIX: &str = "https://keybase.io/i/t/";
const BASE30: &[u8] = b"abcdefghjkmnpqrsuvwxyz23456789";
static SCRYPT_SLOTS: Semaphore = Semaphore::const_new(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TeamJoinInput {
    Name(String),
    InviteLink,
}

enum Target {
    Name(String),
    Invite {
        short_id: String,
        key: Zeroizing<String>,
    },
}

/// Local validation for the UI and mock backend. Never returns an invitation secret.
pub fn team_join_input(input: &str) -> Result<TeamJoinInput> {
    Ok(match parse(input)? {
        Target::Name(n) => TeamJoinInput::Name(n),
        Target::Invite { .. } => TeamJoinInput::InviteLink,
    })
}

fn parse(input: &str) -> Result<Target> {
    let input = input.trim();
    if input.is_empty() || input.len() > 1024 {
        return Err(client_err(
            "Enter a team name or a modern Keybase invitation link.",
        ));
    }
    if let Some(link) = input.strip_prefix(PREFIX) {
        let (id, key) = link
            .split_once('#')
            .ok_or_else(|| client_err("The invitation link is missing its secret fragment."))?;
        if !(16..=28).contains(&id.len())
            || !id.bytes().all(|c| c.is_ascii_alphanumeric())
            || key.len() != 28
            || key.as_bytes().get(7) != Some(&b'+')
            || !key
                .bytes()
                .enumerate()
                .all(|(i, c)| c.is_ascii_alphanumeric() || (i == 7 && c == b'+'))
        {
            return Err(client_err(
                "This is not a valid modern Keybase team invitation link.",
            ));
        }
        return Ok(Target::Invite {
            short_id: id.to_ascii_lowercase(),
            key: Zeroizing::new(key.to_ascii_lowercase()),
        });
    }
    // A malformed/legacy secret must never fall back to a server-side team-name lookup.
    if input.contains([':', '/', '#', '+', '@']) {
        return Err(client_err(
            "Use a team name or a https://keybase.io/i/t/ invitation link. Email, phone and legacy invitation tokens are not supported.",
        ));
    }
    let name = normalize_name(input)?;
    Ok(Target::Name(name))
}

fn normalize_name(name: &str) -> Result<String> {
    let parts = crate::team::parse_team_name(name)
        .map_err(|_| client_err("Enter a valid team name, such as my_team or my_team.subteam."))?;
    if parts[0].starts_with('_') {
        return Err(client_err("Only named teams can be joined here."));
    }
    Ok(parts.join("."))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    store: u64,
    uid: String,
    eldest: u64,
}

impl Binding {
    fn of(o: &Online) -> Self {
        let me = o.me();
        Self {
            store: o.store.id,
            uid: me.user.uid.clone(),
            eldest: me.user.subchain_start,
        }
    }
}

enum Kind {
    Name,
    Invite {
        id: String,
        key: Zeroizing<[u8; 32]>,
    },
}

struct Prepared {
    binding: Binding,
    name: String,
    team_id: Option<String>,
    inviter: Option<String>,
    open: bool,
    already_member: bool,
    kind: Kind,
}

/// Opaque, account-bound preparation. Debug intentionally omits all invitation material.
#[derive(Clone)]
pub struct TeamJoinPreview(Arc<Prepared>);

impl fmt::Debug for TeamJoinPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TeamJoinPreview")
            .field("name", &self.0.name)
            .field("invitation", &self.is_invitation())
            .finish_non_exhaustive()
    }
}

impl TeamJoinPreview {
    pub fn name(&self) -> &str {
        &self.0.name
    }
    pub fn inviter(&self) -> Option<&str> {
        self.0.inviter.as_deref()
    }
    pub fn is_invitation(&self) -> bool {
        matches!(self.0.kind, Kind::Invite { .. })
    }
    pub fn is_open(&self) -> bool {
        self.0.open
    }
    pub fn already_member(&self) -> bool {
        self.0.already_member
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeamJoinState {
    /// A private team's admins must approve the request.
    Requested,
    /// Accepted by the API, but the verified team/chat keys are not available yet.
    PendingKeys,
    Joined,
}

#[derive(Clone, Debug)]
pub struct TeamJoinOutcome {
    pub name: String,
    pub state: TeamJoinState,
    /// Present only after verified membership and an authenticated #general.
    pub conversation: Option<ConvSummary>,
    pub verification_error: Option<String>,
}

fn mac(key: &[u8], payload: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(payload);
    Zeroizing::new(m.finalize().into_bytes().into())
}

fn short_id(id: &[u8; 16]) -> String {
    let mut n = u128::from_be_bytes(*id);
    let mut out = Vec::new();
    while n != 0 {
        out.push(BASE30[(n % 30) as usize]);
        n /= 30;
    }
    out.extend(id.iter().take_while(|&&v| v == 0).map(|_| BASE30[0]));
    out.reverse();
    String::from_utf8(out).expect("base30 is ASCII")
}

fn derive(key: &str) -> Result<(String, String, Zeroizing<[u8; 32]>)> {
    let params = scrypt::Params::new(10, 8, 1, 32).expect("valid Seitan scrypt parameters");
    let mut stretched = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(key.as_bytes(), &[], &params, stretched.as_mut()).map_err(client_err)?;
    let payload = msgpack::encode(&map([
        ("stage", Value::from("invite_id")),
        ("version", Value::from(3)),
    ]));
    let digest = mac(stretched.as_ref(), &payload);
    let mut id = [0; 16];
    id[..15].copy_from_slice(&digest[..15]);
    id[15] = 0x27; // libkb.InviteIDTag
    Ok((hex::encode(id), short_id(&id), stretched))
}

fn acceptance(key: &[u8], uid: &str, eldest: u64, now: i64) -> Zeroizing<String> {
    let payload = msgpack::encode(&map([
        ("ctime", Value::from(now)),
        ("eldest_seqno", Value::from(eldest)),
        ("stage", Value::from("accept")),
        ("uid", Value::from(uid)),
        ("version", Value::from(3)),
    ]));
    let h = mac(key, &payload);
    Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&h[..32]))
}

async fn prepare(api: &Api, binding: Binding, target: Target) -> Result<TeamJoinPreview> {
    let mut p = Prepared {
        binding,
        name: String::new(),
        team_id: None,
        inviter: None,
        open: false,
        already_member: false,
        kind: Kind::Name,
    };
    match target {
        Target::Name(name) => p.name = name,
        Target::Invite {
            short_id: provided,
            key,
        } => {
            // Hold the permit in the blocking worker, including after caller cancellation.
            let permit = SCRYPT_SLOTS.acquire().await.map_err(client_err)?;
            let (id, short, key) = blocking(move || {
                let _permit = permit;
                derive(&key)
            })
            .await?;
            if short != provided {
                return Err(client_err(
                    "The invitation link's identifier does not match its secret.",
                ));
            }
            let details = api
                .get_json(
                    "team/get_invite_details",
                    &[("invite_id", &id)],
                    Auth::Required,
                    &[SC_OK],
                )
                .await?;
            let name = details["team_name"]
                .as_str()
                .ok_or_else(|| client_err("Invitation details do not contain a team name."))?;
            p.name = normalize_name(name)
                .map_err(|_| client_err("Invitation details contain an invalid team name."))?;
            let team_id = details["team_id"]
                .as_str()
                .ok_or_else(|| client_err("Invitation details do not contain a team id."))?;
            if hex::decode(team_id).ok().is_none_or(|id| id.len() != 16) {
                return Err(client_err("Invitation details contain an invalid team id."));
            }
            p.team_id = Some(team_id.to_ascii_lowercase());
            if details["inviter_reset_or_del"].as_bool() == Some(true) {
                return Err(client_err(
                    "This invitation's creator reset or deleted their account. Ask a team admin for a new invitation.",
                ));
            }
            p.inviter = details["inviter_username"]
                .as_str()
                .filter(|s| {
                    s.len() <= 32 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                })
                .map(str::to_string);
            p.open = details["team_is_open"].as_bool().unwrap_or(false);
            p.already_member = details["is_member"].as_bool().unwrap_or(false);
            p.kind = Kind::Invite { id, key };
        }
    }
    Ok(TeamJoinPreview(Arc::new(p)))
}

async fn post(api: &Api, preview: &TeamJoinPreview, now: i64) -> Result<TeamJoinOutcome> {
    let p = &preview.0;
    let mut state = TeamJoinState::PendingKeys;
    match &p.kind {
        Kind::Name => {
            let r = api
                .post_form(
                    "team/request_access",
                    &[("team", &p.name)],
                    Auth::Required,
                    &[SC_OK],
                )
                .await?;
            if !r["is_open"].as_bool().unwrap_or(false) {
                state = TeamJoinState::Requested;
            }
        }
        Kind::Invite { id, key } => {
            let akey = acceptance(key.as_ref(), &p.binding.uid, p.binding.eldest, now);
            api.post_form(
                "team/seitan_invitelink",
                &[
                    ("akey", &akey),
                    ("unix_timestamp", &now.to_string()),
                    ("invite_id", id),
                ],
                Auth::Required,
                &[SC_OK],
            )
            .await?;
        }
    }
    Ok(TeamJoinOutcome {
        name: p.name.clone(),
        state,
        conversation: None,
        verification_error: None,
    })
}

fn current_ticket(preview: &TeamJoinPreview, binding: &Binding) -> Result<()> {
    if preview.0.binding != *binding {
        return Err(client_err(
            "This team invitation belongs to an earlier account session. Open it again.",
        ));
    }
    Ok(())
}

/// Acknowledged acceptance and verification have separate deadlines: a slow
/// metadata scan is pending verification, not a failed request to join.
async fn finish_join(
    mut outcome: TeamJoinOutcome,
    verification: impl Future<Output = Result<Option<ConvSummary>>>,
) -> TeamJoinOutcome {
    match timed_for("verify team join", Duration::from_secs(30), verification).await {
        Ok(Some(summary)) => {
            outcome.state = TeamJoinState::Joined;
            outcome.conversation = Some(summary);
        }
        Ok(None) => {}
        Err(e) => outcome.verification_error = Some(e.to_string()),
    }
    outcome
}

impl Client {
    /// Prepare a team-name request or a modern invitation, without accepting it.
    pub async fn prepare_team_join(&self, input: &str) -> Result<TeamJoinPreview> {
        let target = parse(input)?;
        let o = self.online().await?;
        o.guard(timed_for(
            "prepare team join",
            Duration::from_secs(60),
            prepare(&o.api, Binding::of(&o), target),
        ))
        .await
    }

    /// An explicit user confirmation. The ticket cannot be reused under another local
    /// session or user incarnation. The API acknowledgement alone is always pending.
    pub async fn accept_team_join(&self, preview: TeamJoinPreview) -> Result<TeamJoinOutcome> {
        let o = self.online().await?;
        let outcome = o.guard(timed_for("join team", Duration::from_secs(90), async {
            current_ticket(&preview, &Binding::of(&o))?;
            o.refresh_me().await?;
            current_ticket(&preview, &Binding::of(&o))?;
            // An existing member need not send another access request. Only the fresh,
            // verified role is used for this shortcut; an API hint cannot prove membership.
            let member = if matches!(preview.0.kind, Kind::Name) {
                match o.current_team_member(preview.name()).await {
                    Ok(member) => member,
                    Err(e) if o.is_closed() => return Err(e),
                    Err(_) => false,
                }
            } else {
                false
            };
            current_ticket(&preview, &Binding::of(&o))?;
            if member {
                Ok(TeamJoinOutcome {
                    name: preview.name().into(),
                    state: TeamJoinState::PendingKeys,
                    conversation: None,
                    verification_error: None,
                })
            } else {
                post(&o.api, &preview, chat::now_ms().div_euclid(1000)).await
            }
        })).await?;
        o.guard(async {
            let outcome = finish_join(outcome, async {
                current_ticket(&preview, &Binding::of(&o))?;
                o.joined_team_conversation(preview.name(), preview.0.team_id.as_deref()).await
            }).await;
            if let Some(summary) = &outcome.conversation {
                o.emit(Event::ConvUpdated(summary.clone()));
            }
            Ok(outcome)
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value as Json, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn vector() -> Json {
        serde_json::from_str(include_str!("../../tests/data/team-join-v3.json")).unwrap()
    }
    fn link() -> String {
        let v = vector();
        format!(
            "{PREFIX}{}#{}",
            v["short_id"].as_str().unwrap(),
            v["token"].as_str().unwrap()
        )
    }
    fn binding() -> Binding {
        Binding {
            store: 7,
            uid: vector()["uid"].as_str().unwrap().into(),
            eldest: 5,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn acknowledged_join_is_not_failed_by_a_verification_timeout() {
        for state in [TeamJoinState::Requested, TeamJoinState::PendingKeys] {
            let outcome = finish_join(TeamJoinOutcome {
                name: "large_team".into(), state, conversation: None, verification_error: None,
            }, std::future::pending::<Result<Option<ConvSummary>>>()).await;
            assert_eq!(outcome.name, "large_team");
            assert_eq!(outcome.state, state);
            assert!(outcome.conversation.is_none());
            assert!(outcome.verification_error.unwrap().contains("timed out"));
        }
    }

    #[test]
    fn modern_link_protocol_matches_independent_go_vectors() {
        // Generated with Go scrypt, Keybase go-codec (canonical maps, WriteExt), and
        // the pinned upstream Seitan v3 algorithms, independently of this Rust code.
        let v = vector();
        let (id, short, key) = derive(v["token"].as_str().unwrap()).unwrap();
        assert_eq!(hex::encode(key.as_ref()), v["stretched"]);
        assert_eq!(id, v["invite_id"]);
        assert_eq!(short, v["short_id"]);
        let id_payload = msgpack::encode(&map([
            ("stage", Value::from("invite_id")),
            ("version", Value::from(3)),
        ]));
        assert_eq!(hex::encode(id_payload), v["id_payload"]);
        let accepted = acceptance(key.as_ref(), v["uid"].as_str().unwrap(), 5, 1_700_000_000);
        assert_eq!(accepted.as_str(), v["akey"]);
        let mut leading = [0; 16];
        leading[15] = 0x27;
        assert_eq!(short_id(&leading), v["leading_zero_short"]);
        assert_ne!(
            acceptance(
                key.as_ref(),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                5,
                1_700_000_000
            ),
            accepted
        );
        assert_ne!(
            acceptance(key.as_ref(), v["uid"].as_str().unwrap(), 6, 1_700_000_000),
            accepted
        );
        assert_ne!(
            acceptance(key.as_ref(), v["uid"].as_str().unwrap(), 5, 1_700_000_001),
            accepted
        );
    }

    #[test]
    fn inputs_are_strict_and_secret_tokens_never_fall_back_to_team_names() {
        assert_eq!(
            team_join_input(" My_Team.Sub ").unwrap(),
            TeamJoinInput::Name("my_team.sub".into())
        );
        assert_eq!(team_join_input(&link()).unwrap(), TeamJoinInput::InviteLink);
        for bad in [
            "",
            "a",
            "https://example.com/i/t/abcdefghijklmnop#abcdefg+hjkmnpqrsuvwxyz23456",
            "http://keybase.io/i/t/abcdefghijklmnop#abcdefg+hjkmnpqrsuvwxyz23456",
            "https://keybase.io.evil/i/t/abcdefghijklmnop#abcdefg+hjkmnpqrsuvwxyz23456",
            "https://keybase.io@evil/i/t/abcdefghijklmnop#abcdefg+hjkmnpqrsuvwxyz23456",
            "someone@example.com",
            "+123456789",
            "abcde+legacytoken",
            "https://keybase.io/i/t/abcdefghijklmnop?secret=abc#abcdefg+hjkmnpqrsuvwxyz23456",
            "https://keybase.io/i/t/abcdefghijklmnop#short",
            "my team",
            "my_team/#secret",
            "__keybase_implicit_team__abcdef",
        ] {
            assert!(team_join_input(bad).is_err(), "{bad}");
        }
    }

    async fn transport(responses: Vec<Json>) -> (Api, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api::for_test(format!("http://{}/", listener.local_addr().unwrap()));
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in responses {
                let (mut socket, _) =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut bytes = Vec::new();
                let end = loop {
                    let mut buf = [0; 1024];
                    let n = socket.read(&mut buf).await.unwrap();
                    assert_ne!(n, 0);
                    bytes.extend_from_slice(&buf[..n]);
                    assert!(bytes.len() < 32 * 1024);
                    if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&bytes[..end]);
                let length: usize = headers
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::trim)
                            .and_then(|n| n.parse().ok())
                    })
                    .unwrap_or(0);
                while bytes.len() < end + length {
                    let mut buf = [0; 1024];
                    let n = socket.read(&mut buf).await.unwrap();
                    assert_ne!(n, 0);
                    bytes.extend_from_slice(&buf[..n]);
                }
                requests.push(String::from_utf8(bytes).unwrap());
                let body = response.to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            }
            requests
        });
        (api, task)
    }

    #[tokio::test]
    async fn invitation_transport_sends_only_derived_acceptance_and_acknowledgement_stays_pending()
    {
        let (api, requests) = transport(vec![json!({"status":{"code":0},"team_name":"example_team","team_id":"11111111111111111111111111111124","inviter_username":"alice","team_is_open":false,"is_member":false}), json!({"status":{"code":0}})]).await;
        let preview = prepare(&api, binding(), parse(&link()).unwrap())
            .await
            .unwrap();
        assert_eq!(preview.name(), "example_team");
        assert_eq!(preview.inviter(), Some("alice"));
        let outcome = post(&api, &preview, 1_700_000_000).await.unwrap();
        assert_eq!(outcome.state, TeamJoinState::PendingKeys);
        assert!(outcome.conversation.is_none());
        let requests = requests.await.unwrap();
        assert!(requests[0].starts_with(
            "GET /team/get_invite_details.json?invite_id=4f4ad236dff5bf1ed3797037d975e727 "
        ));
        assert!(requests[1].starts_with("POST /team/seitan_invitelink.json "));
        let fields: HashMap<_, _> =
            url::form_urlencoded::parse(requests[1].split_once("\r\n\r\n").unwrap().1.as_bytes())
                .into_owned()
                .collect();
        assert_eq!(fields["invite_id"], vector()["invite_id"]);
        assert_eq!(fields["akey"], vector()["akey"]);
        assert_eq!(fields["unix_timestamp"], "1700000000");
        assert_eq!(fields.len(), 3);
        for request in requests {
            assert!(!request.contains(vector()["token"].as_str().unwrap()));
        }
        let debug = format!("{preview:?}");
        assert!(!debug.contains(vector()["token"].as_str().unwrap()));
        assert!(!debug.contains(vector()["stretched"].as_str().unwrap()));
        for changed in [
            Binding {
                store: 8,
                ..binding()
            },
            Binding {
                uid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                ..binding()
            },
            Binding {
                eldest: 6,
                ..binding()
            },
        ] {
            assert!(current_ticket(&preview, &changed).is_err());
        }
        assert!(current_ticket(&preview, &binding()).is_ok());
    }

    #[tokio::test]
    async fn an_unverified_membership_hint_cannot_skip_invitation_acceptance() {
        let (api, requests) = transport(vec![json!({"status":{"code":0},"team_name":"example_team","team_id":"11111111111111111111111111111124","is_member":true}), json!({"status":{"code":0}})]).await;
        let preview = prepare(&api, binding(), parse(&link()).unwrap())
            .await
            .unwrap();
        assert!(preview.already_member());
        let outcome = post(&api, &preview, 1_700_000_000).await.unwrap();
        assert_eq!(outcome.state, TeamJoinState::PendingKeys);
        assert!(outcome.conversation.is_none());
        assert!(requests.await.unwrap()[1].starts_with("POST /team/seitan_invitelink.json "));
    }

    #[tokio::test]
    async fn team_names_request_access_without_inventing_membership() {
        for open in [false, true] {
            let (api, requests) =
                transport(vec![json!({"status":{"code":0},"is_open":open})]).await;
            let preview = prepare(&api, binding(), parse("my_team").unwrap())
                .await
                .unwrap();
            let outcome = post(&api, &preview, 1_700_000_000).await.unwrap();
            assert_eq!(
                outcome.state,
                if open {
                    TeamJoinState::PendingKeys
                } else {
                    TeamJoinState::Requested
                }
            );
            assert!(outcome.conversation.is_none());
            let requests = requests.await.unwrap();
            assert!(requests[0].starts_with("POST /team/request_access.json "));
            assert_eq!(
                requests[0].split_once("\r\n\r\n").unwrap().1,
                "team=my_team"
            );
        }
    }

    #[tokio::test]
    async fn a_mismatched_link_stops_before_any_api_request() {
        let api = Api::for_test("http://127.0.0.1:9/".into());
        let invalid = link().replace(
            vector()["short_id"].as_str().unwrap(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        let err = prepare(&api, binding(), parse(&invalid).unwrap())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("identifier does not match"));
    }

    #[tokio::test]
    async fn cancelling_a_queued_derivation_cannot_start_network_work() {
        let all = tokio::time::timeout(Duration::from_secs(5), SCRYPT_SLOTS.acquire_many(2))
            .await
            .unwrap()
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api::for_test(format!("http://{}/", listener.local_addr().unwrap()));
        let pending =
            tokio::spawn(async move { prepare(&api, binding(), parse(&link()).unwrap()).await });
        tokio::task::yield_now().await;
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        drop(all);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
}
