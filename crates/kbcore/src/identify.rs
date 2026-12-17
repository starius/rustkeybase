//! Identify (identify.md §2-6): the identity table of a verified sigchain, remote proof checks
//! (PVL and parameterized "generic social" proofs) with Go's proof cache rules, tracking
//! ("following") diffs, and track/untrack statements.
//!
//! Nothing here is on the chat path: the client runs identifies in the background, each proof
//! check with its own timeout.

use crate::api::{Api, Auth, SC_OK};
use crate::crypto::{Kid, SigningKey, b64_encode, random_bytes, sha256};
use crate::error::{Error, Result, decode_err};
use crate::merkle::Root;
use crate::pvl::{self, Net, ProofError, ProofInfo, ProofStatus, Pvl, Service};
use crate::user::{LinkId, LinkView, User, jstr};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn id_err(m: impl std::fmt::Display) -> Error {
    Error::Identify(m.to_string())
}

/// One fetch of a proof (Go's external API has no tighter bound).
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
/// One proof check, all steps included.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
/// Shared across profiles and across HTTP/DNS proof types, including custom proof services.
const MAX_PARALLEL_PROOFS: usize = 4;
static PROOF_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_PARALLEL_PROOFS);
/// Bodies larger than this are refused.
const MAX_BODY: usize = 8 << 20;

async fn admitted_proof(
    check: impl std::future::Future<Output = std::result::Result<(), ProofError>>,
) -> std::result::Result<(), ProofError> {
    let _slot = PROOF_SLOTS
        .acquire()
        .await
        .expect("proof admission is never closed");
    // Queueing is covered by the caller's identify deadline. Each admitted check still
    // gets its full timeout; cancellation drops both its network future and its permit.
    tokio::time::timeout(CHECK_TIMEOUT, check)
        .await
        .unwrap_or_else(|_| {
            Err(ProofError::new(
                ProofStatus::TIMEOUT,
                "timed out checking the proof",
            ))
        })
}

/// `keybase1.ProofState`.
pub mod state {
    pub const NONE: i64 = 0;
    pub const OK: i64 = 1;
    pub const TEMP_FAILURE: i64 = 2;
    pub const PERM_FAILURE: i64 = 3;
    pub const LOOKING: i64 = 4;
    pub const REVOKED: i64 = 7;
    pub const UNKNOWN_TYPE: i64 = 9;
    pub const SIG_HINT_MISSING: i64 = 10;
    pub const UNCHECKED: i64 = 11;
}

/// `ProofErrorToState`.
pub fn proof_state(r: &std::result::Result<(), ProofError>) -> i64 {
    match r {
        Ok(()) => state::OK,
        Err(e) => match e.status {
            ProofStatus::NO_HINT => state::SIG_HINT_MISSING,
            ProofStatus::UNKNOWN_TYPE => state::UNKNOWN_TYPE,
            ProofStatus::UNCHECKED => state::UNCHECKED,
            _ => state::TEMP_FAILURE,
        },
    }
}

// ---------------------------------------------------------------------------------------------
// The identity table (libkb/id_table.go)

/// What a remote proof claims (`ServiceBlock`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProofKind {
    /// A social network account: `twitter`, `github`, ..., or a parameterized service domain.
    Social {
        service: String,
        username: String,
    },
    /// A web site (`http`/`https`).
    Web {
        https: bool,
        host: String,
    },
    Dns {
        domain: String,
    },
}

/// Services with their own proof type (`RemoteServiceTypes`); any other is a generic one.
const REMOTE_SERVICES: [&str; 12] = [
    "keybase",
    "twitter",
    "facebook",
    "github",
    "reddit",
    "coinbase",
    "hackernews",
    "https",
    "http",
    "dns",
    "rooter",
    "generic_social",
];

impl ProofKind {
    /// `ParseServiceBlock` (a link's `body.service` or a tracked proof's `check_data_json`).
    pub fn parse(j: &Json) -> Option<ProofKind> {
        if let Some(p) = j["protocol"].as_str() {
            return match (p, j["hostname"].as_str(), j["domain"].as_str()) {
                ("http:", Some(h), _) => Some(ProofKind::Web {
                    https: false,
                    host: h.into(),
                }),
                ("https:", Some(h), _) => Some(ProofKind::Web {
                    https: true,
                    host: h.into(),
                }),
                ("dns", None, Some(d)) => Some(ProofKind::Dns { domain: d.into() }),
                _ => None,
            };
        }
        match (j["name"].as_str(), j["username"].as_str()) {
            (Some(s), Some(u)) if !s.is_empty() => Some(ProofKind::Social {
                service: s.into(),
                username: u.into(),
            }),
            _ => None,
        }
    }

    /// The table key: per service, `http` for both web protocols (`TableKey`).
    pub fn table_key(&self) -> &str {
        match self {
            ProofKind::Social { service, .. } => service,
            ProofKind::Web { .. } => "http",
            ProofKind::Dns { .. } => "dns",
        }
    }

    /// The service name shown to people: `twitter`, `https`, `dns`, `mastodon.social`.
    pub fn service(&self) -> &str {
        match self {
            ProofKind::Social { service, .. } => service,
            ProofKind::Web { https: true, .. } => "https",
            ProofKind::Web { https: false, .. } => "http",
            ProofKind::Dns { .. } => "dns",
        }
    }

    /// The remote name: username, host or domain.
    pub fn value(&self) -> &str {
        match self {
            ProofKind::Social { username, .. } => username,
            ProofKind::Web { host, .. } => host,
            ProofKind::Dns { domain } => domain,
        }
    }

    /// `ToIDString`: `user@service`, `https://host`, `dns://domain`.
    pub fn id_string(&self) -> String {
        match self {
            ProofKind::Social { service, username } => format!("{username}@{service}"),
            _ => format!("{}://{}", self.service(), self.value()),
        }
    }

    /// Social proofs: only the newest per service counts (`LastWriterWins`).
    pub fn last_writer_wins(&self) -> bool {
        matches!(self, ProofKind::Social { .. })
    }

    pub fn is_generic(&self) -> bool {
        matches!(self, ProofKind::Social { service, .. } if !REMOTE_SERVICES.contains(&service.as_str()))
    }

    /// `keybase1.ProofType`.
    pub fn proof_type(&self) -> i64 {
        match self {
            ProofKind::Web { .. } => Service::GenericWebSite.proof_type(),
            ProofKind::Dns { .. } => Service::Dns.proof_type(),
            ProofKind::Social { service, .. } => Service::from_kit_name(service)
                .filter(|_| !self.is_generic())
                .map_or(Service::GenericSocial.proof_type(), Service::proof_type),
        }
    }

    /// `CheckDataJSON` (what a track statement records).
    pub fn check_data(&self) -> Json {
        match self {
            ProofKind::Social { service, username } => {
                json!({"name": service, "username": username})
            }
            ProofKind::Web { https, host } => {
                json!({"protocol": if *https { "https:" } else { "http:" }, "hostname": host})
            }
            ProofKind::Dns { domain } => json!({"protocol": "dns", "domain": domain}),
        }
    }

    /// `ToKeyValuePair`.
    fn key_value(&self) -> (&str, &str) {
        (self.service(), self.value())
    }
}

/// An active remote proof link.
#[derive(Clone, Debug)]
pub struct ProofLink {
    pub kind: ProofKind,
    pub seqno: u64,
    pub link_id: LinkId,
    pub prev: Option<LinkId>,
    pub ctime: i64,
    pub etime: i64,
    /// Candidate signature bodies and their sig id bases (see [`LinkView::sig_bodies`]).
    pub sig_bodies: Vec<(Vec<u8>, [u8; 32])>,
}

impl ProofLink {
    fn sig_id(&self) -> [u8; 32] {
        self.sig_bodies[0].1
    }
}

/// A track link of the tracker's own chain (`TrackChainLink`).
#[derive(Clone, Debug)]
pub struct TrackLink {
    pub seqno: u64,
    pub ctime: i64,
    pub uid: String,
    pub username: String,
    /// `body.track`.
    pub track: Json,
}

/// A proof as recorded in a track statement (`convertTrackedProofToServiceBlock`).
#[derive(Clone, Debug)]
pub struct Tracked {
    pub kind: ProofKind,
    pub state: i64,
}

impl TrackLink {
    /// The tracked proofs (defunct coinbase proofs and unparseable ones are skipped).
    pub fn proofs(&self) -> Vec<Tracked> {
        self.track["remote_proofs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| {
                let rkp = &p["remote_key_proof"];
                let pt = rkp["proof_type"].as_i64()?;
                if pt == Service::Coinbase.proof_type() {
                    return None;
                }
                let state = rkp["state"].as_i64()?;
                Some(Tracked {
                    kind: ProofKind::parse(&rkp["check_data_json"])?,
                    state,
                })
            })
            .collect()
    }
    fn eldest(&self) -> Option<Kid> {
        jstr(&self.track, &["key", "kid"]).and_then(|k| Kid::from_hex(k).ok())
    }
    fn tail_seqno(&self) -> u64 {
        self.track["seq_tail"]["seqno"].as_u64().unwrap_or(0)
    }
    fn pgp_kids(&self) -> Vec<Kid> {
        self.track["pgp_keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| k["kid"].as_str().and_then(|k| Kid::from_hex(k).ok()))
            .collect()
    }
}

/// The identity table of a user's current subchain.
#[derive(Clone, Debug, Default)]
pub struct IdTable {
    /// Active remote proofs, in chain order.
    pub proofs: Vec<ProofLink>,
    /// Cryptocurrency addresses (type, address): the newest per type.
    pub crypto: Vec<(String, String)>,
    pub stellar: Option<String>,
    /// Active tracks by lowercase username.
    pub tracks: BTreeMap<String, TrackLink>,
}

impl IdTable {
    /// Build the table from the current subchain's links (`IdentityTable.populate`).
    pub fn build(links: &[LinkView]) -> IdTable {
        // Revocations by sig id, from anywhere in the subchain.
        let mut revoked_ids: HashSet<[u8; 32]> = HashSet::new();
        for l in links {
            let r = &l.json["body"]["revoke"];
            let ids = r["sig_id"].as_str().into_iter().chain(
                r["sig_ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Json::as_str),
            );
            for s in ids {
                if let Some(b) = s
                    .get(..64)
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                {
                    revoked_ids.insert(b);
                }
            }
        }
        let revoked = |l: &LinkView| l.sig_bodies.iter().any(|(_, id)| revoked_ids.contains(id));

        let mut t = IdTable::default();
        let mut all: Vec<(ProofLink, bool)> = Vec::new();
        let mut crypto: Vec<(String, String)> = Vec::new();
        for l in links {
            let b = &l.json["body"];
            match l.typ.as_str() {
                "web_service_binding" => {
                    if let Some(kind) = ProofKind::parse(&b["service"])
                        && kind.proof_type() != Service::Coinbase.proof_type()
                    {
                        let expire = l.json["expire_in"].as_i64().unwrap_or(0);
                        let p = ProofLink {
                            kind,
                            seqno: l.seqno,
                            link_id: l.id,
                            prev: l.prev,
                            ctime: l.ctime,
                            etime: l.ctime + expire,
                            sig_bodies: l.sig_bodies.clone(),
                        };
                        all.push((p, revoked(l)));
                    }
                }
                "cryptocurrency" if !revoked(l) => {
                    if let (Some(ty), Some(a)) = (
                        jstr(b, &["cryptocurrency", "type"]),
                        jstr(b, &["cryptocurrency", "address"]),
                    ) {
                        crypto.retain(|(t, _)| t != ty);
                        crypto.push((ty.into(), a.into()));
                    }
                }
                "wallet.stellar" if !revoked(l) => {
                    if let Some(a) = jstr(b, &["wallet", "address"]) {
                        t.stellar = Some(a.into());
                    }
                }
                "track" if !revoked(l) => {
                    if let (Some(uid), Some(name)) = (
                        jstr(b, &["track", "id"]),
                        jstr(b, &["track", "basics", "username"]),
                    ) {
                        t.tracks.insert(
                            name.to_lowercase(),
                            TrackLink {
                                seqno: l.seqno,
                                ctime: l.ctime,
                                uid: uid.into(),
                                username: name.into(),
                                track: b["track"].clone(),
                            },
                        );
                    }
                }
                "untrack" => {
                    if let Some(name) = jstr(b, &["untrack", "basics", "username"]) {
                        t.tracks.remove(&name.to_lowercase());
                    }
                }
                _ => {}
            }
        }
        // RemoteProofLinks.active: per table key, newest first. Only the newest link of a
        // last-writer-wins service counts (if revoked, the service has no proof); a revoked
        // web/DNS proof still hides older links to the same place. Defunct (coinbase) proofs
        // are not in the table (`isProofTypeDefunct`).
        let mut keys: Vec<&str> = Vec::new();
        for (p, _) in &all {
            if !keys.contains(&p.kind.table_key()) {
                keys.push(p.kind.table_key());
            }
        }
        let mut active: Vec<ProofLink> = Vec::new();
        for k in keys {
            let mut seen = HashSet::new();
            for (p, revoked) in all.iter().rev().filter(|(p, _)| p.kind.table_key() == k) {
                if seen.insert(p.kind.id_string().to_lowercase()) && !revoked {
                    active.push(p.clone());
                }
                if p.kind.last_writer_wins() {
                    break;
                }
            }
        }
        active.sort_by_key(|p| p.seqno);
        t.proofs = active;
        t.crypto = crypto;
        t
    }

    /// The active track of `uid` (`TrackChainLinkFor`).
    pub fn track_of(&self, uid: &str) -> Option<&TrackLink> {
        self.tracks.values().find(|t| t.uid == uid)
    }
}

// ---------------------------------------------------------------------------------------------
// Sig hints, kits, generic social configs

/// A server-given hint for a proof (`SigHint`): where to look. Unverified.
#[derive(Clone, Debug, Default)]
pub struct Hint {
    pub api_url: String,
    pub human_url: String,
    pub remote_id: String,
}

/// `GET sig/hints` (no session): hint per sig id base (lowercase hex, no suffix).
pub async fn fetch_hints(api: &Api, uid: &str) -> Result<HashMap<String, Hint>> {
    let r = api
        .get_json(
            "sig/hints",
            &[("uid", uid), ("low", "0")],
            Auth::None,
            &[SC_OK],
        )
        .await?;
    Ok(r["hints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| {
            let id = h["sig_id"].as_str()?.get(..64)?.to_lowercase();
            let s = |k: &str| h[k].as_str().unwrap_or_default().to_string();
            Some((
                id,
                Hint {
                    api_url: s("api_url"),
                    human_url: s("human_url"),
                    remote_id: s("remote_id"),
                },
            ))
        })
        .collect())
}

/// A parameterized proof service (`ParamProofServiceConfig`).
#[derive(Clone, Debug)]
pub struct GenericConfig {
    pub domain: String,
    pub display_name: String,
    username_re: regex::Regex,
    username_min: usize,
    username_max: usize,
    check_url: String,
    check_path: Json,
    profile_url: String,
}

/// Parse the `proof_params` kit entry: the valid service configs by domain.
pub fn parse_generic_configs(entry: &Json) -> HashMap<String, GenericConfig> {
    let mut out = HashMap::new();
    for s in entry["services"].as_array().into_iter().flatten() {
        let c = &s["config"];
        let st = |k: &str| c[k].as_str().unwrap_or_default().to_string();
        let (domain, check_url, profile_url) = (st("domain"), st("check_url"), st("profile_url"));
        // `parseAndValidate`: the username regexp compiles, the check URL has the username.
        let Ok(re) = regex::Regex::new(c["username"]["re"].as_str().unwrap_or_default()) else {
            continue;
        };
        if domain.is_empty()
            || !check_url.contains("%{username}")
            || !profile_url.contains("%{username}")
        {
            continue;
        }
        out.insert(
            domain.clone(),
            GenericConfig {
                display_name: st("display_name"),
                domain,
                username_re: re,
                username_min: c["username"]["min"].as_u64().unwrap_or(0) as usize,
                username_max: c["username"]["max"].as_u64().unwrap_or(0) as usize,
                check_url,
                check_path: c["check_path"].clone(),
                profile_url,
            },
        );
    }
    out
}

impl GenericConfig {
    pub fn profile_url(&self, remote: &str) -> String {
        self.profile_url.replacen("%{username}", remote, 1)
    }

    /// `GenericSocialProofChecker.CheckStatus`.
    async fn check<N: Net>(
        &self,
        net: &N,
        username: &str,
        remote: &str,
        sig_id: &[u8; 32],
    ) -> std::result::Result<(), ProofError> {
        let bad_user = |m: String| {
            ProofError::new(
                ProofStatus::BAD_USERNAME,
                format!("remoteUsername {remote} was invalid: {m}"),
            )
        };
        if remote.len() < self.username_min {
            return Err(bad_user(format!(
                "username must be at least {} characters",
                self.username_min
            )));
        }
        if remote.len() > self.username_max {
            return Err(bad_user(format!(
                "username can be at most {} characters",
                self.username_max
            )));
        }
        if !self.username_re.is_match(&remote.to_lowercase()) {
            return Err(bad_user("bad username".into()));
        }
        let url = self.check_url.replacen("%{username}", remote, 1);
        if !url.to_lowercase().contains(&remote.to_lowercase()) {
            return Err(ProofError::new(ProofStatus::BAD_API_URL, "Bad api url"));
        }
        let body = net.get(&url).await?;
        let doc: Json = serde_json::from_str(&body)
            .map_err(|e| ProofError::new(ProofStatus::INTERNAL_ERROR, format!("bad JSON: {e}")))?;
        let sels = self.check_path.as_array().cloned().unwrap_or_default();
        let results = select_json(&doc, &sels);
        if results.len() != 1 {
            return Err(ProofError::new(
                ProofStatus::CONTENT_FAILURE,
                "Json selector did not match any values",
            ));
        }
        let proofs = results[0].as_array().ok_or_else(|| {
            ProofError::new(
                ProofStatus::CONTENT_FAILURE,
                "Json could not be deserialized",
            )
        })?;
        let want = format!("{}0f", hex::encode(sig_id));
        let mut found_user = false;
        for p in proofs {
            let kb = p["kb_username"].as_str().unwrap_or_default();
            if kb == username
                && p["sig_hash"]
                    .as_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&want))
            {
                return Ok(());
            }
            found_user |= kb == username;
        }
        Err(ProofError::new(
            ProofStatus::NOT_FOUND,
            if found_user {
                "Unable to find the proof, signature mismatch"
            } else {
                "Unable to find the proof"
            },
        ))
    }
}

/// `jsonhelpers.AtSelectorPath` for check paths (int index, key, `{"all": true}`).
fn select_json<'a>(v: &'a Json, sels: &[Json]) -> Vec<&'a Json> {
    let Some((s, rest)) = sels.split_first() else {
        return vec![v];
    };
    if let Some(i) = s.as_i64() {
        let Some(a) = v.as_array() else {
            return Vec::new();
        };
        let n = a.len() as i64;
        let i = if i < 0 { n + i } else { i };
        return if (0..n).contains(&i) {
            select_json(&a[i as usize], rest)
        } else {
            Vec::new()
        };
    }
    if let Some(k) = s.as_str() {
        return v
            .as_object()
            .and_then(|o| o.get(k))
            .map(|x| select_json(x, rest))
            .unwrap_or_default();
    }
    if s["all"] == true {
        let children: Vec<&Json> = match v {
            Json::Object(o) => o.values().collect(),
            Json::Array(a) => a.iter().collect(),
            _ => Vec::new(),
        };
        return children
            .into_iter()
            .flat_map(|c| select_json(c, rest))
            .collect();
    }
    Vec::new()
}

/// The kits of the current Merkle root (identify.md §3), cached by hash.
#[derive(Default)]
pub struct Kits {
    pvl: Mutex<HashMap<String, Arc<std::result::Result<Pvl, String>>>>,
    params: Mutex<HashMap<String, Arc<HashMap<String, GenericConfig>>>>,
}

/// The kits a check runs with.
#[derive(Clone)]
pub struct KitSet {
    /// `(hash, parsed PVL)`; `None` if it could not be loaded (`MISSING_PVL`).
    pub pvl: Option<(String, Arc<std::result::Result<Pvl, String>>)>,
    pub params: Arc<HashMap<String, GenericConfig>>,
}

impl Kits {
    async fn fetch(api: &Api, endpoint: &str, hash: &str) -> Result<Json> {
        let r = api
            .get_json(endpoint, &[("hash", hash)], Auth::None, &[SC_OK])
            .await?;
        pvl::open_kit(&r, hash).map_err(id_err)
    }

    /// The kits named by `root` (a fresh, verified root).
    pub async fn load(&self, api: &Api, root: &Root) -> KitSet {
        let mut set = KitSet {
            pvl: None,
            params: Arc::default(),
        };
        if let Some(h) = &root.pvl_hash {
            let have = self.pvl.lock().unwrap().get(h).cloned();
            let p = match have {
                Some(p) => Some(p),
                None => match Self::fetch(api, "merkle/pvl", h).await {
                    Ok(entry) => {
                        let p = Arc::new(Pvl::parse(&entry));
                        self.pvl.lock().unwrap().insert(h.clone(), p.clone());
                        Some(p)
                    }
                    Err(_) => None,
                },
            };
            set.pvl = p.map(|p| (h.clone(), p));
        }
        if let Some(h) = &root.proof_services_hash {
            let have = self.params.lock().unwrap().get(h).cloned();
            set.params = match have {
                Some(p) => p,
                None => match Self::fetch(api, "merkle/proof_params", h).await {
                    Ok(entry) => {
                        let p = Arc::new(parse_generic_configs(&entry));
                        self.params.lock().unwrap().insert(h.clone(), p.clone());
                        p
                    }
                    Err(_) => Arc::default(),
                },
            };
        }
        set
    }
}

// ---------------------------------------------------------------------------------------------
// The network

/// Proof fetches over the public internet (`ExternalAPIEngine`): Mozilla's roots, redirects
/// followed, `http:` allowed (web proofs may be plain http). The URLs come from other people's
/// proofs, so only public addresses are ever contacted: every hostname (the first request and
/// each redirect) is resolved by [`PublicOnly`], IP literals are checked by [`public_url`] on
/// every hop, and no proxy is used (it would resolve names itself).
pub struct Http {
    client: reqwest::Client,
}

/// Whether `ip` is a public unicast address (not loopback, private, link-local, CGNAT,
/// multicast, documentation, reserved; IPv4 inside IPv6 judged as IPv4).
pub fn is_public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_unspecified()
                || v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v.segments();
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
                // NAT64: the embedded IPv4 address is what is reached.
                let o = v.octets();
                return is_public_ip(IpAddr::V4(std::net::Ipv4Addr::new(
                    o[12], o[13], o[14], o[15],
                )));
            }
            !(v.is_unspecified()
                || v.is_loopback()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || s[..6] == [0; 6])
        }
    }
}

/// An `http(s)` URL whose host, if an IP literal, is public (names are checked when resolved).
fn public_url(u: &url::Url) -> std::result::Result<(), String> {
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("refusing to fetch {u}"));
    }
    let ip = match u.host() {
        Some(url::Host::Ipv4(a)) => std::net::IpAddr::V4(a),
        Some(url::Host::Ipv6(a)) => std::net::IpAddr::V6(a),
        Some(url::Host::Domain(_)) => return Ok(()),
        None => return Err(format!("no host in {u}")),
    };
    if is_public_ip(ip) {
        Ok(())
    } else {
        Err(format!("refusing to fetch {u}: not a public address"))
    }
}

/// The system resolver, keeping only public addresses (none left: an error).
pub(crate) struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| is_public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

impl Http {
    pub fn new() -> Result<Http> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| decode_err(format!("TLS: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 10 {
                    return attempt.error("too many redirects");
                }
                match public_url(attempt.url()) {
                    Ok(()) => attempt.follow(),
                    Err(e) => attempt.error(e),
                }
            }))
            .dns_resolver(Arc::new(PublicOnly))
            .no_proxy()
            .tls_backend_preconfigured(tls)
            .timeout(FETCH_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| Error::Http {
                endpoint: "proof fetch".into(),
                source: e,
            })?;
        Ok(Http { client })
    }
}

impl Net for Http {
    async fn get(&self, url: &str) -> std::result::Result<String, ProofError> {
        let internal = |m: String| ProofError::new(ProofStatus::INTERNAL_ERROR, m);
        let u = url::Url::parse(url).map_err(|e| internal(format!("bad url {url}: {e}")))?;
        public_url(&u).map_err(internal)?;
        let mut resp = self
            .client
            .get(u)
            .header(reqwest::header::USER_AGENT, crate::user_agent())
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    ProofError::new(ProofStatus::TIMEOUT, format!("timed out fetching {url}"))
                } else {
                    ProofError::new(ProofStatus::HOST_UNREACHABLE, format!("{url}: {e}"))
                }
            })?;
        let st = resp.status();
        if st.as_u16() != 200 {
            return Err(pvl::http_error(
                st.as_u16(),
                st.canonical_reason().unwrap_or_default(),
                url,
            ));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| internal(format!("{url}: {e}")))?
        {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BODY {
                return Err(internal(format!("{url}: reply too large")));
            }
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    async fn txt(&self, domain: &str) -> std::result::Result<Vec<String>, String> {
        crate::dns::lookup_txt(domain).await
    }
}

// ---------------------------------------------------------------------------------------------
// The proof cache (libkb/proof_cache.go)

/// A cached proof check result, by sig id (persisted in the vault, as Go keeps it in LevelDB).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CachedProof {
    /// `ProofStatus` code; 1 (`OK`) for success.
    pub status: i32,
    pub desc: String,
    /// Unix seconds.
    pub time: i64,
    pub pvl_hash: String,
    pub human_url: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Aged,
    Rancid,
}

const CACHE_SHORT: i64 = 30 * 60;
const CACHE_MEDIUM: i64 = 6 * 3600;
const CACHE_LONG: i64 = 48 * 3600;
/// At most this many results are kept (the oldest are dropped).
pub const CACHE_MAX: usize = 1000;

impl CachedProof {
    fn ok(&self) -> bool {
        self.status == ProofStatus::OK.0
    }
    /// `CheckResult.Freshness`.
    pub fn freshness(&self, now: i64) -> Freshness {
        let age = now - self.time;
        let st = ProofStatus(self.status);
        if self.ok() {
            if age < CACHE_MEDIUM {
                Freshness::Fresh
            } else if age < CACHE_LONG {
                Freshness::Aged
            } else {
                Freshness::Rancid
            }
        } else if st.is_pvl_bad() || st.is_soft() || age >= CACHE_SHORT {
            Freshness::Rancid
        } else {
            Freshness::Fresh
        }
    }
    fn result(&self) -> std::result::Result<(), ProofError> {
        if self.ok() {
            Ok(())
        } else {
            Err(ProofError::new(ProofStatus(self.status), self.desc.clone()))
        }
    }
}

/// The proof cache: in memory, saved to the vault by the client when changed.
#[derive(Default)]
pub struct ProofCache {
    map: Mutex<HashMap<String, CachedProof>>,
    dirty: std::sync::atomic::AtomicBool,
}

impl ProofCache {
    pub fn load(entries: BTreeMap<String, CachedProof>) -> ProofCache {
        ProofCache {
            map: Mutex::new(entries.into_iter().collect()),
            dirty: Default::default(),
        }
    }
    /// The entry for `sig_id`, if made with the PVL kit `pvl_hash` (`ProofCache.Get`).
    pub fn get(&self, sig_id: &str, pvl_hash: &str) -> Option<CachedProof> {
        self.map
            .lock()
            .unwrap()
            .get(sig_id)
            .filter(|c| !c.pvl_hash.is_empty() && c.pvl_hash == pvl_hash)
            .cloned()
    }
    pub fn put(&self, sig_id: &str, c: CachedProof) {
        let mut m = self.map.lock().unwrap();
        m.insert(sig_id.to_string(), c);
        if m.len() > CACHE_MAX {
            let mut v: Vec<(String, i64)> = m.iter().map(|(k, c)| (k.clone(), c.time)).collect();
            v.sort_by_key(|(_, t)| *t);
            for (k, _) in v.into_iter().take(m.len() - CACHE_MAX) {
                m.remove(&k);
            }
        }
        self.dirty.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    /// A snapshot to persist, if anything changed since the last one.
    pub fn take_dirty(&self) -> Option<BTreeMap<String, CachedProof>> {
        if !self.dirty.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        Some(
            self.map
                .lock()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Checking proofs

/// The result of checking one proof.
#[derive(Clone, Debug)]
pub struct Checked {
    pub result: std::result::Result<(), ProofError>,
    pub human_url: String,
    /// The error was soft and an earlier success is shown instead (Go's snooze).
    pub snoozed: Option<ProofError>,
    pub cached: bool,
}

/// What a check needs.
pub struct CheckEnv<'a, N: Net> {
    pub net: &'a N,
    pub kits: &'a KitSet,
    pub hints: &'a HashMap<String, Hint>,
    pub cache: &'a ProofCache,
    pub username: &'a str,
    /// Active mode fetches self-hosted (web, DNS) proofs; passive mode leaves them unchecked.
    pub active: bool,
    pub now: i64,
}

impl<N: Net> CheckEnv<'_, N> {
    /// `IdentityTable.proofRemoteCheck`.
    pub async fn check(&self, p: &ProofLink, tracked_state: Option<i64>) -> Checked {
        let done = |r, human_url: String| Checked {
            result: r,
            human_url,
            snoozed: None,
            cached: false,
        };
        let Some((pvl_hash, pvl)) = &self.kits.pvl else {
            return done(
                Err(ProofError::new(
                    ProofStatus::MISSING_PVL,
                    "error getting pvl",
                )),
                String::new(),
            );
        };
        // The hint names the sig id; for pre-1.0.16 links it picks the right encoding.
        let found = p.sig_bodies.iter().find_map(|(body, id)| {
            self.hints
                .get(&hex::encode(id))
                .map(|h| (body.clone(), *id, h.clone()))
        });
        let Some((body, sig_id, hint)) = found else {
            return done(
                Err(ProofError::new(
                    ProofStatus::NO_HINT,
                    format!("No server-given hint for sig={}0f", hex::encode(p.sig_id())),
                )),
                String::new(),
            );
        };
        let generic = if p.kind.is_generic() {
            let ProofKind::Social { service, .. } = &p.kind else {
                unreachable!()
            };
            match self.kits.params.get(service) {
                Some(c) => Some(c),
                None => {
                    return done(
                        Err(ProofError::new(
                            ProofStatus::UNKNOWN_TYPE,
                            format!("unknown proof service {service}"),
                        )),
                        String::new(),
                    );
                }
            }
        } else {
            None
        };
        let human_url = match generic {
            Some(c) => c.profile_url(p.kind.value()),
            None => hint.human_url.clone(),
        };
        let key = hex::encode(sig_id);
        let cached = self.cache.get(&key, pvl_hash);
        if let Some(c) = &cached
            && c.freshness(self.now) == Freshness::Fresh
        {
            return Checked {
                result: c.result(),
                human_url: if c.human_url.is_empty() {
                    human_url
                } else {
                    c.human_url.clone()
                },
                snoozed: None,
                cached: true,
            };
        }
        let tracked = tracked_state.is_some_and(|s| s != state::NONE && s != state::UNCHECKED);
        let self_hosted = matches!(p.kind, ProofKind::Web { .. } | ProofKind::Dns { .. });
        let fut = async {
            if let Some(c) = generic {
                return c
                    .check(self.net, self.username, p.kind.value(), &sig_id)
                    .await;
            }
            let (service, hostname, protocol, remote) = match &p.kind {
                ProofKind::Social { service, username } => (
                    Service::from_kit_name(service),
                    String::new(),
                    String::new(),
                    username.clone(),
                ),
                ProofKind::Web { https, host } => (
                    Some(Service::GenericWebSite),
                    host.clone(),
                    if *https { "https:" } else { "http:" }.to_string(),
                    String::new(),
                ),
                ProofKind::Dns { domain } => (
                    Some(Service::Dns),
                    domain.clone(),
                    "dns".into(),
                    String::new(),
                ),
            };
            let Some(service) = service else {
                return Err(ProofError::new(
                    ProofStatus::UNKNOWN_TYPE,
                    "unknown proof type",
                ));
            };
            let info = ProofInfo {
                sig_body: body.clone(),
                username: self.username.to_string(),
                remote_username: remote,
                hostname,
                protocol,
                api_url: hint.api_url.clone(),
            };
            pvl::check_proof(pvl, service, &info, self.net).await
        };
        let result = if self_hosted && !(self.active || tracked) {
            Err(ProofError::new(
                ProofStatus::UNCHECKED,
                "Proof unchecked due to privacy concerns",
            ))
        } else {
            admitted_proof(fut).await
        };
        if let Err(e) = &result
            && e.status.is_soft()
            && let Some(c) = &cached
            && c.ok()
            && c.freshness(self.now) != Freshness::Rancid
        {
            return Checked {
                result: Ok(()),
                human_url,
                snoozed: Some(e.clone()),
                cached: true,
            };
        }
        self.cache.put(
            &key,
            CachedProof {
                status: match &result {
                    Ok(()) => ProofStatus::OK.0,
                    Err(e) => e.status.0,
                },
                desc: result
                    .as_ref()
                    .err()
                    .map(|e| e.desc.clone())
                    .unwrap_or_default(),
                time: self.now,
                pvl_hash: pvl_hash.clone(),
                human_url: human_url.clone(),
            },
        );
        done(result, human_url)
    }
}

// ---------------------------------------------------------------------------------------------
// Tracking diffs (libkb/track.go, identify_state.go)

/// A difference between what we followed and what we see now (`TrackDiff`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Diff {
    /// Same as followed.
    None,
    /// Not followed before (new since the follow).
    New,
    /// Followed a different name for this service.
    Clash { expected: String },
    /// http upgraded to https.
    Upgraded,
    /// A followed proof (or PGP key) is gone.
    Revoked(String),
    /// Worked when followed, fails now.
    RemoteFail,
    /// Did not work when followed, works now.
    RemoteWorking,
    /// Failed when followed and fails differently now.
    RemoteChanged,
    /// The account was reset since the follow.
    NewEldest {
        tracked: Option<String>,
        observed: Option<String>,
    },
}

impl Diff {
    pub fn breaks_tracking(&self) -> bool {
        matches!(
            self,
            Diff::Clash { .. } | Diff::Revoked(_) | Diff::RemoteFail | Diff::NewEldest { .. }
        )
    }
    pub fn same_as_tracked(&self) -> bool {
        matches!(self, Diff::None)
    }
    /// `ToDisplayString`.
    pub fn text(&self) -> String {
        match self {
            Diff::None => "followed".into(),
            Diff::New => "new".into(),
            Diff::Clash { expected } => format!("CHANGED from \"{expected}\""),
            Diff::Upgraded => "Upgraded from http to https".into(),
            Diff::Revoked(what) => format!("Deleted proof: {what}"),
            Diff::RemoteFail => "remote failed".into(),
            Diff::RemoteWorking => "newly working".into(),
            Diff::RemoteChanged => "changed".into(),
            Diff::NewEldest { tracked, observed } => match (tracked, observed) {
                (None, o) => format!(
                    "No key when followed; established new eldest key {}",
                    o.as_deref().unwrap_or("(none)")
                ),
                (Some(t), Some(o)) if t == o => {
                    format!("Account reset! Old key was {t}; new key is the same")
                }
                (Some(t), o) => format!(
                    "Account reset! Old key was {t}; new key is {}",
                    o.as_deref().unwrap_or("(none)")
                ),
            },
        }
    }
}

/// `keybase1.TrackStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackStatus {
    NewOk,
    NewZeroProofs,
    NewFailProofs,
    UpdateOk,
    UpdateNewProofs,
    UpdateBrokenFailedProofs,
    UpdateBrokenRevoked,
}

/// `ComputeTrackDiff` of one proof against the followed set.
fn track_diff(kind: &ProofKind, tracked: &[Tracked]) -> Diff {
    match kind {
        ProofKind::Social { .. } => {
            let (k, v) = kind.key_value();
            match tracked.iter().rfind(|t| t.kind.key_value().0 == k) {
                None => Diff::New,
                Some(t) if !cicmp(t.kind.key_value().1, v) => Diff::Clash {
                    expected: t.kind.key_value().1.to_string(),
                },
                Some(_) => Diff::None,
            }
        }
        _ => {
            let has = |proto: &str| {
                tracked.iter().any(|t| {
                    let (k, v) = t.kind.key_value();
                    k == proto && cicmp(v, kind.value())
                })
            };
            if has(kind.service()) {
                Diff::None
            } else if kind.service() == "https" && has("http") {
                Diff::Upgraded
            } else {
                Diff::New
            }
        }
    }
}

fn cicmp(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// `ComputeRemoteDiff`.
fn remote_diff(tracked: i64, observed: i64) -> Diff {
    if observed == tracked {
        Diff::None
    } else if observed == state::OK {
        Diff::RemoteWorking
    } else if tracked == state::OK {
        Diff::RemoteFail
    } else {
        Diff::RemoteChanged
    }
}

// ---------------------------------------------------------------------------------------------
// Identify

/// Server-provided profile fields (`user/lookup` `profile`, `pictures`): shown, never trusted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Profile {
    pub full_name: String,
    pub bio: String,
    pub location: String,
    pub avatar_url: String,
    pub(crate) last_id_change: Option<i64>,
    pub(crate) id_version: Option<i64>,
}

pub async fn fetch_profile(api: &Api, uid: &str) -> Result<Profile> {
    let r = api
        .get_json(
            "user/lookup",
            &[("uid", uid), ("fields", "basics,profile,pictures")],
            Auth::None,
            &[SC_OK],
        )
        .await?;
    let t = &r["them"];
    let t = if t.is_array() { &t[0] } else { t };
    let s = |p: &[&str]| jstr(t, p).unwrap_or_default().to_string();
    Ok(Profile {
        full_name: s(&["profile", "full_name"]),
        bio: s(&["profile", "bio"]),
        location: s(&["profile", "location"]),
        avatar_url: s(&["pictures", "primary", "url"]),
        last_id_change: t["basics"]["last_id_change"].as_i64(),
        id_version: t["basics"]["id_version"].as_i64(),
    })
}

/// One proof as shown in a profile.
#[derive(Clone, Debug)]
pub struct ProofResult {
    pub kind: ProofKind,
    /// `None` while not checked yet.
    pub result: Option<std::result::Result<(), ProofError>>,
    pub human_url: String,
    /// Against the followed proofs (only when following).
    pub diff: Option<Diff>,
    pub remote_diff: Option<Diff>,
    /// Shown as OK although the latest check failed softly (an earlier success is recent).
    pub snoozed: Option<ProofError>,
    pub(crate) link: ProofLink,
}

impl ProofResult {
    pub fn state(&self) -> i64 {
        self.result.as_ref().map_or(state::LOOKING, proof_state)
    }
    pub fn ok(&self) -> bool {
        matches!(self.result, Some(Ok(())))
    }
    /// Breaks the follow (differs from what we followed in a way that matters).
    pub fn breaks(&self) -> bool {
        self.diff.as_ref().is_some_and(Diff::breaks_tracking)
            || self.remote_diff.as_ref().is_some_and(Diff::breaks_tracking)
    }
}

/// A device of the identified user (from its verified sigchain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSummary {
    pub id: String,
    pub name: String,
    pub typ: String,
    /// Delegation time of its signing key.
    pub added: i64,
    pub active: bool,
}

/// What follow needs about the identified user (their tail, keys and basics).
#[derive(Clone, Debug)]
pub(crate) struct TrackBasis {
    pub uid: String,
    pub username: String,
    pub eldest: Option<Kid>,
    pub eldest_fingerprint: Option<String>,
    pub pgp: BTreeMap<Kid, String>,
    /// (seqno, link id, sig id base) of their chain's last link.
    pub tail: Option<(u64, LinkId, [u8; 32])>,
    pub last_id_change: Option<i64>,
    pub id_version: Option<i64>,
}

/// The result of identifying a user.
#[derive(Clone, Debug)]
pub struct Identity {
    pub uid: String,
    pub username: String,
    pub profile: Profile,
    /// (KID hex, fingerprint) of active PGP keys.
    pub pgp_keys: Vec<(String, String)>,
    pub proofs: Vec<ProofResult>,
    pub crypto: Vec<(String, String)>,
    pub stellar: Option<String>,
    pub devices: Vec<DeviceSummary>,
    /// When we started following them (unix seconds), if we do.
    pub following_since: Option<i64>,
    /// Followed proofs and keys that are gone, and key changes (account reset).
    pub revoked: Vec<Diff>,
    pub key_diffs: Vec<Diff>,
    /// Remote proofs were checked (otherwise only listed).
    pub checked: bool,
    pub(crate) basis: TrackBasis,
}

impl Identity {
    /// `IdentifyOutcome.TrackStatus`.
    pub fn track_status(&self) -> TrackStatus {
        if !self.revoked.is_empty() {
            return TrackStatus::UpdateBrokenRevoked;
        }
        let fails = self.proofs.iter().filter(|p| p.breaks()).count()
            + self
                .key_diffs
                .iter()
                .filter(|d| d.breaks_tracking())
                .count();
        if fails > 0 {
            return TrackStatus::UpdateBrokenFailedProofs;
        }
        if self.following_since.is_some() {
            let changed = |d: &Option<Diff>| d.as_ref().is_some_and(|d| !d.same_as_tracked());
            let changes = self
                .proofs
                .iter()
                .filter(|p| changed(&p.diff) || changed(&p.remote_diff))
                .count()
                + self
                    .key_diffs
                    .iter()
                    .filter(|d| !d.same_as_tracked())
                    .count();
            return if changes > 0 {
                TrackStatus::UpdateNewProofs
            } else {
                TrackStatus::UpdateOk
            };
        }
        let ok = self.proofs.iter().filter(|p| p.ok()).count();
        if ok == 0 {
            TrackStatus::NewZeroProofs
        } else if ok < self.proofs.len() {
            TrackStatus::NewFailProofs
        } else {
            TrackStatus::NewOk
        }
    }

    /// We follow them and something changed for the worse since (the official client warns).
    pub fn broken(&self) -> bool {
        self.following_since.is_some()
            && matches!(
                self.track_status(),
                TrackStatus::UpdateBrokenRevoked | TrackStatus::UpdateBrokenFailedProofs
            )
    }

    /// Human-readable reasons for [`Identity::broken`].
    pub fn problems(&self) -> Vec<String> {
        let mut v: Vec<String> = self.revoked.iter().map(Diff::text).collect();
        v.extend(
            self.key_diffs
                .iter()
                .filter(|d| d.breaks_tracking())
                .map(Diff::text),
        );
        for p in self.proofs.iter().filter(|p| p.breaks()) {
            let why = match (&p.diff, &p.remote_diff) {
                (Some(d), _) if d.breaks_tracking() => d.text(),
                _ => match &p.result {
                    Some(Err(e)) => format!("failed: {}", e.desc),
                    _ => "changed".into(),
                },
            };
            v.push(format!("{} {}: {why}", p.kind.service(), p.kind.value()));
        }
        v
    }
}

/// Everything identify needs about a user, loaded and verified.
pub struct Loaded {
    pub user: User,
    pub table: IdTable,
    pub(crate) basis: TrackBasis,
}

/// Build the identity table of a verified user from the raw links it was verified from.
pub fn load(
    user: &User,
    raw_links: &[Json],
    pgp: &[crate::pgp::PgpKey],
    profile: &Profile,
) -> Result<Loaded> {
    let n = user.tail.map_or(0, |t| t.0) as usize;
    let raw = &raw_links[..n.min(raw_links.len())];
    let views = crate::user::link_views(&user.uid, &user.username, raw, user.subchain_start)?;
    let table = IdTable::build(&views);
    let tail = match (user.tail, views.last()) {
        (Some((s, id)), Some(v)) if v.seqno == s => Some((s, id, v.sig_bodies[0].1)),
        (Some((s, _)), _) => {
            // The last link is before the current subchain or stubbed: find its sig id.
            let all = crate::user::link_views(&user.uid, &user.username, raw, s)?;
            all.last()
                .filter(|v| v.seqno == s)
                .map(|v| (s, v.id, v.sig_bodies[0].1))
        }
        _ => None,
    };
    let fp_of = |k: &Kid| {
        pgp.iter()
            .find(|p| &p.kid == k)
            .map(|p| p.fingerprint.clone())
    };
    let basis = TrackBasis {
        uid: user.uid.clone(),
        username: user.username.clone(),
        eldest: user.eldest.clone(),
        eldest_fingerprint: user.eldest.as_ref().and_then(fp_of),
        pgp: user.pgp_fingerprints.clone(),
        tail,
        last_id_change: profile.last_id_change,
        id_version: profile.id_version,
    };
    Ok(Loaded {
        user: user.clone(),
        table,
        basis,
    })
}

/// Compute the identity of `them` as seen by a tracker whose active track of them is `track`.
/// With `env`, proofs are checked (concurrently); otherwise they are listed as unchecked.
pub async fn identify<N: Net>(
    them: &Loaded,
    profile: Profile,
    track: Option<&TrackLink>,
    env: Option<&CheckEnv<'_, N>>,
) -> Identity {
    let tracked: Vec<Tracked> = track.map(TrackLink::proofs).unwrap_or_default();
    let tracked_state = |k: &ProofKind| {
        let id = k.id_string().to_lowercase();
        tracked
            .iter()
            .find(|t| t.kind.id_string().to_lowercase() == id)
            .map_or(state::NONE, |t| t.state)
    };
    let checks = them.table.proofs.iter().map(|p| async move {
        match env {
            Some(env) => Some(env.check(p, track.map(|_| tracked_state(&p.kind))).await),
            None => None,
        }
    });
    let results = futures_util::future::join_all(checks).await;
    let mut proofs = Vec::new();
    for (p, c) in them.table.proofs.iter().zip(results) {
        let (result, human_url, snoozed) = match c {
            Some(c) => (Some(c.result), c.human_url, c.snoozed),
            None => (None, String::new(), None),
        };
        let mut r = ProofResult {
            kind: p.kind.clone(),
            result,
            human_url,
            diff: None,
            remote_diff: None,
            snoozed,
            link: p.clone(),
        };
        if track.is_some() {
            r.diff = Some(track_diff(&p.kind, &tracked));
            if let Some(res) = &r.result {
                r.remote_diff = Some(remote_diff(tracked_state(&p.kind), proof_state(res)));
            }
        }
        proofs.push(r);
    }

    let u = &them.user;
    let mut revoked = Vec::new();
    let mut key_diffs = Vec::new();
    if let Some(t) = track {
        // Followed proofs that worked and are gone (`computeRevokedProofs`).
        for tp in tracked.iter().filter(|t| t.state == state::OK) {
            let present = them.table.proofs.iter().any(|p| {
                if tp.kind.last_writer_wins() {
                    p.kind.key_value().0 == tp.kind.key_value().0
                } else {
                    p.kind.id_string().to_lowercase() == tp.kind.id_string().to_lowercase()
                }
            });
            if !present {
                revoked.push(Diff::Revoked(tp.kind.id_string()));
            }
        }
        // Keys (`computeKeyDiffs`).
        let te = t.eldest();
        if te != u.eldest || u.subchain_start > t.tail_seqno() {
            key_diffs.push(Diff::NewEldest {
                tracked: te.map(|k| k.to_hex()),
                observed: u.eldest.as_ref().map(Kid::to_hex),
            });
        }
        let tpgp = t.pgp_kids();
        for k in u.pgp_fingerprints.keys() {
            if !tpgp.contains(k) {
                key_diffs.push(Diff::New);
            }
        }
        for k in &tpgp {
            if !u.pgp_fingerprints.contains_key(k) {
                let d = Diff::Revoked(format!("PGP key {}", k.to_hex()));
                key_diffs.push(d.clone());
                revoked.push(d);
            }
        }
    }

    let mut devices: Vec<DeviceSummary> = u
        .devices
        .values()
        .map(|d| {
            let added = u
                .keys
                .values()
                .filter(|k| k.sibkey && u.kid_to_device.get(&k.kid) == Some(&d.id))
                .map(|k| k.delegated_ctime)
                .max()
                .unwrap_or(0);
            DeviceSummary {
                id: d.id.clone(),
                name: d.name.clone(),
                typ: d.typ.clone(),
                added,
                active: d.status == 1,
            }
        })
        .collect();
    devices.sort_by(|a, b| b.active.cmp(&a.active).then(a.added.cmp(&b.added)));
    Identity {
        uid: u.uid.clone(),
        username: u.username.clone(),
        profile,
        pgp_keys: u
            .pgp_fingerprints
            .iter()
            .map(|(k, f)| (k.to_hex(), f.clone()))
            .collect(),
        proofs,
        crypto: them.table.crypto.clone(),
        stellar: them.table.stellar.clone(),
        devices,
        following_since: track.map(|t| t.ctime),
        revoked,
        key_diffs,
        checked: env.is_some(),
        basis: them.basis.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Track / untrack statements (identify.md §6)

/// What signs a track/untrack link: our verified self and device signing key.
pub struct Signer<'a> {
    pub me: &'a User,
    pub key: &'a SigningKey,
}

/// A link signed and ready for `follow`.
#[derive(Debug)]
pub struct SignedTrack {
    pub seqno: u64,
    pub link_id: LinkId,
    pub sig_id: [u8; 32],
    pub form: Vec<(&'static str, String)>,
}

const SIG_EXPIRE_IN: i64 = 504_576_000;
const LINK_TYPE_TRACK: i64 = 3;
const LINK_TYPE_UNTRACK: i64 = 4;
const SEQTYPE_PUBLIC: i64 = 1;
const SIG_TYPE_REMOTE_PROOF: i64 = 2;

fn entropy() -> String {
    b64_encode(&random_bytes::<18>())
}

use crate::provision::go_json;

/// The `track` section (`ToTrackingStatement`) for an identify result.
pub fn track_section(id: &Identity) -> Json {
    let b = &id.basis;
    let mut key = json!({});
    if let Some(e) = &b.eldest {
        key["kid"] = json!(e.to_hex());
        if let Some(fp) = &b.eldest_fingerprint {
            key["key_fingerprint"] = json!(fp);
        }
    }
    let mut basics = json!({"username": b.username});
    if let Some(v) = b.last_id_change {
        basics["last_id_change"] = json!(v);
    }
    if let Some(v) = b.id_version {
        basics["id_version"] = json!(v);
    }
    let seq_tail = match &b.tail {
        Some((seqno, link_id, sig_id)) => json!({
            "payload_hash": hex::encode(link_id),
            "seqno": seqno,
            "sig_id": format!("{}0f", hex::encode(sig_id)),
        }),
        None => Json::Null,
    };
    let remote_proofs: Vec<Json> = id
        .proofs
        .iter()
        .map(|p| {
            json!({
                "ctime": p.link.ctime,
                "curr": hex::encode(p.link.link_id),
                "etime": p.link.etime,
                "prev": p.link.prev.map(hex::encode),
                "remote_key_proof": {
                    "check_data_json": p.kind.check_data(),
                    "proof_type": p.kind.proof_type(),
                    "state": p.state(),
                },
                "sig_id": format!("{}0f", hex::encode(p.link.sig_id())),
                "sig_type": SIG_TYPE_REMOTE_PROOF,
            })
        })
        .collect();
    let mut t = json!({
        "basics": basics,
        "entropy": entropy(),
        "id": b.uid,
        "remote_proofs": remote_proofs,
        "seq_tail": seq_tail,
    });
    if b.eldest.is_some() {
        t["key"] = key;
    }
    if !b.pgp.is_empty() {
        t["pgp_keys"] = json!(
            b.pgp
                .iter()
                .map(|(k, f)| json!({"key_fingerprint": f, "kid": k.to_hex()}))
                .collect::<Vec<_>>()
        );
    }
    t
}

/// Build and sign a v2 `track`/`untrack` link after our chain tail (`MakeSigchainV2OuterSig`).
fn sign_v2(
    s: &Signer<'_>,
    root: &Root,
    typ: &str,
    section: Json,
    them_uid: &str,
    ctime: i64,
) -> Result<SignedTrack> {
    let eldest =
        s.me.eldest
            .as_ref()
            .ok_or_else(|| id_err("our account has no current sigchain"))?;
    let (tail_seqno, tail_id) = s.me.tail.ok_or_else(|| id_err("our sigchain is empty"))?;
    let kid = s.key.kid();
    if !s.me.is_active_sibkey(&kid) {
        return Err(id_err("our device key is not an active key of the account"));
    }
    let seqno = tail_seqno + 1;
    let inner = json!({
        "body": {
            "key": {
                "eldest_kid": eldest.to_hex(),
                "host": "keybase.io",
                "kid": kid.to_hex(),
                "uid": s.me.uid,
                "username": s.me.username,
            },
            "merkle_root": {
                "ctime": root.ctime,
                "hash": hex::encode(root.root_hash),
                "hash_meta": hex::encode(root.hash_meta),
                "seqno": root.seqno,
            },
            typ: section,
            "type": typ,
            "version": 2,
        },
        "client": {"name": crate::CLIENT_NAME, "version": crate::version()},
        "ctime": ctime,
        "expire_in": SIG_EXPIRE_IN,
        "prev": hex::encode(tail_id),
        "seqno": seqno,
        "tag": "signature",
    });
    let inner = go_json(&inner)?;
    let v2type = if typ == "track" {
        LINK_TYPE_TRACK
    } else {
        LINK_TYPE_UNTRACK
    };
    use rmpv::Value;
    let outer = crate::msgpack::encode(&Value::Array(vec![
        2.into(),
        seqno.into(),
        crate::msgpack::bin(tail_id.to_vec()),
        crate::msgpack::bin(sha256(inner.as_bytes()).to_vec()),
        v2type.into(),
        SEQTYPE_PUBLIC.into(),
        false.into(),
    ]));
    let sig = s.key.sign_info_v0(&outer);
    let sig_id = sig.sig_id_base(true);
    let form = vec![
        ("sig_id_base", hex::encode(sig_id)),
        ("sig_id_short", pvl::sig_id_short(&sig_id)),
        ("sig", sig.to_armored()),
        ("uid", them_uid.to_string()),
        ("type", typ.to_string()),
        ("signing_kid", kid.to_hex()),
        ("sig_inner", inner),
    ];
    Ok(SignedTrack {
        seqno,
        link_id: sha256(&outer),
        sig_id,
        form,
    })
}

/// A signed track statement for `id` (identified, with its proof states).
pub fn track_link(s: &Signer<'_>, root: &Root, id: &Identity, ctime: i64) -> Result<SignedTrack> {
    if id.uid == s.me.uid {
        return Err(id_err("you cannot follow yourself"));
    }
    sign_v2(s, root, "track", track_section(id), &id.uid, ctime)
}

/// A signed untrack statement for `uid`/`username`.
pub fn untrack_link(
    s: &Signer<'_>,
    root: &Root,
    uid: &str,
    username: &str,
    ctime: i64,
) -> Result<SignedTrack> {
    let section = json!({"basics": {"username": username}, "entropy": entropy(), "id": uid});
    sign_v2(s, root, "untrack", section, uid, ctime)
}

/// `POST follow` (session required).
pub async fn post_follow(api: &Api, t: &SignedTrack) -> Result<()> {
    let form: Vec<(&str, &str)> = t.form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    api.post_form("follow", &form, Auth::Required, &[SC_OK])
        .await
        .map(drop)
}

// ---------------------------------------------------------------------------------------------
// Putting it together

/// What identifies run with: the API, Merkle client, kit cache, proof cache and network.
pub struct Ctx<'a, N: Net> {
    pub api: &'a Api,
    pub merkle: &'a crate::merkle::Merkle,
    pub kits: &'a Kits,
    pub cache: &'a ProofCache,
    pub net: &'a N,
}

/// The identity table of our own (verified) chain, from freshly fetched links that must be the
/// ones `me` was verified from.
pub async fn self_table(api: &Api, me: &User) -> Result<IdTable> {
    let raw = crate::user::fetch_sigs(api, &me.uid).await?;
    let n = me.tail.map_or(0, |t| t.0) as usize;
    if raw.len() < n {
        return Err(id_err("server withholds links of our own sigchain"));
    }
    let views = crate::user::link_views(&me.uid, &me.username, &raw[..n], me.subchain_start)?;
    for v in &views {
        if me.link_ids.get(v.seqno as usize - 1) != Some(&v.id) {
            return Err(id_err("our sigchain changed while loading it"));
        }
    }
    Ok(IdTable::build(&views))
}

/// Load, verify (Merkle-anchored) and identify a user. `mine` is our own identity table (for
/// the follow state); with `check`, remote proofs are checked (`active` also fetches web and
/// DNS proofs). Returns the identity and the verified user.
pub async fn identify_user<N: Net>(
    cx: &Ctx<'_, N>,
    who: crate::user::UserRef<'_>,
    pin: Option<&Kid>,
    mine: Option<&IdTable>,
    check: bool,
    active: bool,
) -> Result<(Identity, User)> {
    let lk = crate::user::lookup(cx.api, who).await?;
    let leaf = cx.merkle.lookup_user(cx.api, &lk.uid).await?;
    let sigs = crate::user::fetch_sigs(cx.api, &lk.uid).await?;
    let user = crate::user::verify_anchored_async(&lk, &sigs, pin, &leaf).await?;
    let profile = fetch_profile(cx.api, &lk.uid).await.unwrap_or_default();
    let loaded = load(&user, &sigs, &lk.pgp, &profile)?;
    let track = mine.and_then(|t| t.track_of(&user.uid));
    let id = if check {
        let root = cx.merkle.root(cx.api, crate::merkle::FRESHNESS).await?;
        let kits = cx.kits.load(cx.api, &root).await;
        let hints = fetch_hints(cx.api, &user.uid).await.unwrap_or_default();
        let env = CheckEnv {
            net: cx.net,
            kits: &kits,
            hints: &hints,
            cache: cx.cache,
            username: &user.username,
            active,
            now: crate::provision::unix_now(),
        };
        identify(&loaded, profile, track, Some(&env)).await
    } else {
        identify::<N>(&loaded, profile, track, None).await
    };
    Ok((id, user))
}

/// Follow `id` (a fresh, checked identify) as `signer`, then wait until our Merkle-anchored
/// chain shows it. Returns our updated self.
pub async fn follow(
    api: &Api,
    merkle: &crate::merkle::Merkle,
    signer: &Signer<'_>,
    pin: Option<&Kid>,
    id: &Identity,
) -> Result<User> {
    if !id.checked {
        return Err(id_err(
            "identify the user (with proof checks) before following",
        ));
    }
    let root = merkle.root(api, crate::merkle::FRESHNESS).await?;
    let t = track_link(signer, &root, id, crate::provision::unix_now())?;
    post_follow(api, &t).await?;
    crate::provision::wait_for_link(api, merkle, &signer.me.uid, pin, t.seqno, &t.link_id, 30).await
}

/// Unfollow `uid`/`username` (we must follow them), then wait for our chain to show it.
pub async fn unfollow(
    api: &Api,
    merkle: &crate::merkle::Merkle,
    signer: &Signer<'_>,
    pin: Option<&Kid>,
    mine: &IdTable,
    uid: &str,
) -> Result<User> {
    let t = mine
        .track_of(uid)
        .ok_or_else(|| id_err("you do not follow this user"))?;
    let root = merkle.root(api, crate::merkle::FRESHNESS).await?;
    let link = untrack_link(
        signer,
        &root,
        uid,
        &t.username,
        crate::provision::unix_now(),
    )?;
    post_follow(api, &link).await?;
    crate::provision::wait_for_link(
        api,
        merkle,
        &signer.me.uid,
        pin,
        link.seqno,
        &link.link_id,
        30,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
            "2001:db8::1",
            "::127.0.0.1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "140.82.112.3",
            "2606:4700::1111",
            "::ffff:8.8.4.4",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        let u = |s: &str| public_url(&url::Url::parse(s).unwrap());
        assert!(u("https://example.com/x").is_ok());
        assert!(u("http://127.0.0.1:8080/").is_err());
        assert!(u("http://[::1]/").is_err());
        assert!(
            u("http://2130706433/").is_err(),
            "decimal IPv4 is parsed as an IP"
        );
        assert!(u("file:///etc/passwd").is_err());
    }

    /// A local server is never contacted, by IP literal or by a name resolving to loopback.
    #[tokio::test]
    async fn proof_fetches_do_not_reach_local_services() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let accepted = tokio::spawn(async move { l.accept().await.is_ok() });
        let h = Http::new().unwrap();
        for url in [
            format!("http://127.0.0.1:{port}/"),
            format!("http://localhost:{port}/"),
        ] {
            assert!(h.get(&url).await.is_err(), "{url}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!accepted.is_finished());
        accepted.abort();
    }

    fn view(seqno: u64, typ: &str, body: Json, sig_id: u8) -> LinkView {
        let mut b = body;
        b["type"] = json!(typ);
        LinkView {
            seqno,
            id: [seqno as u8; 32],
            prev: None,
            sig_version: 2,
            json: json!({"body": b, "expire_in": 100}),
            typ: typ.into(),
            ctime: 1000 + seqno as i64,
            sig_bodies: vec![(vec![sig_id], [sig_id; 32])],
        }
    }

    fn social(s: &str, u: &str) -> Json {
        json!({"service": {"name": s, "username": u}})
    }

    #[test]
    fn table_active_proofs_and_revocations() {
        let revoke = |id: u8| json!({"revoke": {"sig_id": format!("{}0f", hex::encode([id; 32]))}});
        let links = vec![
            view(1, "web_service_binding", social("twitter", "old"), 1),
            view(2, "web_service_binding", social("twitter", "new"), 2),
            view(
                3,
                "web_service_binding",
                json!({"service": {"protocol": "https:", "hostname": "a.com"}}),
                3,
            ),
            view(
                4,
                "web_service_binding",
                json!({"service": {"protocol": "http:", "hostname": "b.com"}}),
                4,
            ),
            view(
                5,
                "web_service_binding",
                json!({"service": {"protocol": "dns", "domain": "c.com"}}),
                5,
            ),
            view(6, "web_service_binding", social("github", "gone"), 6),
            view(7, "revoke", revoke(6), 7),
            view(8, "web_service_binding", social("mastodon.social", "m"), 8),
            view(14, "web_service_binding", social("facebook", "f"), 14),
            view(15, "web_service_binding", social("facebook", "f"), 15),
            view(16, "revoke", revoke(15), 16),
            view(17, "web_service_binding", social("coinbase", "c"), 17),
            view(
                9,
                "cryptocurrency",
                json!({"cryptocurrency": {"type": "bitcoin", "address": "1A"}}),
                9,
            ),
            view(
                10,
                "cryptocurrency",
                json!({"cryptocurrency": {"type": "bitcoin", "address": "1B"}}),
                10,
            ),
            view(
                11,
                "track",
                json!({"track": {"id": "u1", "basics": {"username": "Bob"}}}),
                11,
            ),
            view(
                12,
                "track",
                json!({"track": {"id": "u2", "basics": {"username": "carol"}}}),
                12,
            ),
            view(
                13,
                "untrack",
                json!({"untrack": {"id": "u2", "basics": {"username": "carol"}}}),
                13,
            ),
        ];
        let t = IdTable::build(&links);
        let ids: Vec<String> = t.proofs.iter().map(|p| p.kind.id_string()).collect();
        assert_eq!(
            ids,
            [
                "new@twitter",
                "https://a.com",
                "http://b.com",
                "dns://c.com",
                "m@mastodon.social"
            ]
        );
        assert!(t.proofs[4].kind.is_generic());
        assert_eq!(t.proofs[4].kind.proof_type(), 9);
        assert_eq!(t.proofs[1].kind.proof_type(), 1000);
        assert_eq!(t.crypto, vec![("bitcoin".to_string(), "1B".to_string())]);
        assert!(t.track_of("u1").is_some());
        assert!(t.track_of("u2").is_none());
    }

    #[test]
    fn diffs() {
        let tw = |u: &str| ProofKind::Social {
            service: "twitter".into(),
            username: u.into(),
        };
        let tracked = vec![
            Tracked {
                kind: tw("Alice"),
                state: state::OK,
            },
            Tracked {
                kind: ProofKind::Web {
                    https: false,
                    host: "a.com".into(),
                },
                state: state::OK,
            },
        ];
        assert_eq!(track_diff(&tw("alice"), &tracked), Diff::None);
        assert_eq!(
            track_diff(&tw("eve"), &tracked),
            Diff::Clash {
                expected: "Alice".into()
            }
        );
        assert_eq!(
            track_diff(
                &ProofKind::Web {
                    https: true,
                    host: "a.com".into()
                },
                &tracked
            ),
            Diff::Upgraded
        );
        assert_eq!(
            track_diff(
                &ProofKind::Dns {
                    domain: "a.com".into()
                },
                &tracked
            ),
            Diff::New
        );
        assert_eq!(
            remote_diff(state::OK, state::TEMP_FAILURE),
            Diff::RemoteFail
        );
        assert_eq!(
            remote_diff(state::TEMP_FAILURE, state::OK),
            Diff::RemoteWorking
        );
        assert!(Diff::RemoteFail.breaks_tracking() && !Diff::RemoteChanged.breaks_tracking());
    }

    #[test]
    fn cache_freshness() {
        let c = |status: i32, age: i64| CachedProof {
            status,
            time: 100_000 - age,
            pvl_hash: "h".into(),
            ..Default::default()
        };
        let now = 100_000;
        assert_eq!(c(1, 60).freshness(now), Freshness::Fresh);
        assert_eq!(c(1, 7 * 3600).freshness(now), Freshness::Aged);
        assert_eq!(c(1, 49 * 3600).freshness(now), Freshness::Rancid);
        assert_eq!(c(201, 60).freshness(now), Freshness::Fresh);
        assert_eq!(c(201, 3600).freshness(now), Freshness::Rancid);
        assert_eq!(c(150, 1).freshness(now), Freshness::Rancid);
        assert_eq!(c(308, 1).freshness(now), Freshness::Rancid);
        let pc = ProofCache::default();
        pc.put("a", c(1, 0));
        assert!(pc.get("a", "h").is_some());
        assert!(pc.get("a", "other").is_none());
        assert!(pc.take_dirty().is_some());
        assert!(pc.take_dirty().is_none());
    }

    #[test]
    fn generic_selector() {
        let doc = json!({"keybase_proofs": [{"kb_username": "a", "sig_hash": "x"}]});
        let r = select_json(&doc, &[json!("keybase_proofs")]);
        assert_eq!(r.len(), 1);
        assert!(r[0].is_array());
        assert!(select_json(&doc, &[json!("nope")]).is_empty());
    }
    /// Exercise the actual table/PVL path for two concurrent profiles without network I/O.
    #[tokio::test]
    async fn proof_admission_is_shared_across_concurrent_profiles() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        const COUNT: usize = 64;
        #[derive(Default)]
        struct CountingNet {
            active: AtomicUsize,
            peak: AtomicUsize,
        }
        impl Net for CountingNet {
            async fn get(&self, _: &str) -> std::result::Result<String, ProofError> {
                let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(active, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(2)).await;
                self.active.fetch_sub(1, Ordering::SeqCst);
                Ok(String::new())
            }
            async fn txt(&self, _: &str) -> std::result::Result<Vec<String>, String> {
                unreachable!("only web proofs are used")
            }
        }

        let links: Vec<_> = (0..COUNT).map(|i| view(
            i as u64 + 1,
            "web_service_binding",
            json!({"service": {"protocol": "https:", "hostname": format!("proof-{i}.example")}}),
            i as u8,
        )).collect();
        let table = IdTable::build(&links);
        assert_eq!(
            table.proofs.len(),
            COUNT,
            "all distinct web proofs survive the real table builder"
        );
        let hints = table
            .proofs
            .iter()
            .map(|p| {
                (
                    hex::encode(p.sig_id()),
                    Hint {
                        api_url: format!("https://{}/keybase.txt", p.kind.value()),
                        human_url: String::new(),
                        remote_id: String::new(),
                    },
                )
            })
            .collect();
        let reply: Json =
            serde_json::from_str(include_str!("../tests/data/pvl/kit_reply.json")).unwrap();
        let entry = pvl::open_kit(&reply, reply["hash"].as_str().unwrap()).unwrap();
        let kits = KitSet {
            pvl: Some(("review-kit".into(), Arc::new(Pvl::parse(&entry)))),
            params: Arc::default(),
        };
        let cache = ProofCache::default();
        let net = CountingNet::default();
        let env = CheckEnv {
            net: &net,
            kits: &kits,
            hints: &hints,
            cache: &cache,
            username: "review",
            active: true,
            now: 1_000,
        };
        let them = Loaded {
            user: User::default(),
            table,
            basis: TrackBasis {
                uid: String::new(),
                username: "review".into(),
                eldest: None,
                eldest_fingerprint: None,
                pgp: BTreeMap::new(),
                tail: None,
                last_id_change: None,
                id_version: None,
            },
        };
        let (first, second) = tokio::join!(
            identify(&them, Profile::default(), None, Some(&env)),
            identify(&them, Profile::default(), None, Some(&env)),
        );
        assert!(net.peak.load(Ordering::SeqCst) > 0);
        assert!(net.peak.load(Ordering::SeqCst) <= MAX_PARALLEL_PROOFS);
        assert_eq!(net.active.load(Ordering::SeqCst), 0);
        assert_eq!(first.proofs.len(), COUNT);
        assert_eq!(second.proofs.len(), COUNT);
    }

    #[tokio::test]
    async fn cancelling_an_admitted_proof_releases_its_slot() {
        let (started, ready) = tokio::sync::oneshot::channel();
        let pending = tokio::spawn(admitted_proof(async move {
            let _ = started.send(());
            std::future::pending().await
        }));
        tokio::time::timeout(Duration::from_secs(5), ready)
            .await
            .unwrap()
            .unwrap();
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        // Acquiring every slot catches a leaked permit even when the remaining three work.
        let all = tokio::time::timeout(
            Duration::from_secs(5),
            PROOF_SLOTS.acquire_many(MAX_PARALLEL_PROOFS as u32),
        )
        .await
        .unwrap()
        .unwrap();
        drop(all);
    }
}
