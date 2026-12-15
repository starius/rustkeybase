//! Proof Validation Language (identify.md §3): the interpreter Go's `pvl` package implements, run
//! on the Merkle-anchored PVL kit to check one social/web/DNS proof.
//!
//! Network access goes through [`Net`] so the interpreter is testable (and Go's own unit cases in
//! `tests/data/pvl/go_interp_cases.json` run against it). Fetched HTML is kept as text and parsed
//! per selector, which keeps the futures `Send`.

use crate::crypto::{b64_decode, b64_encode, sha256};
use base64::Engine as _;
use serde_json::Value as Json;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;

/// `keybase1.ProofStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct ProofStatus(pub i32);

macro_rules! statuses {
    ($($name:ident = $v:expr),* $(,)?) => {
        impl ProofStatus {
            $(pub const $name: ProofStatus = ProofStatus($v);)*
            pub fn name(self) -> &'static str {
                match self.0 { $($v => stringify!($name),)* _ => "UNKNOWN" }
            }
            pub fn from_name(s: &str) -> Option<ProofStatus> {
                match s { $(stringify!($name) => Some(ProofStatus($v)),)* _ => None }
            }
        }
    };
}

statuses! {
    NONE = 0, OK = 1, LOCAL = 2, FOUND = 3,
    BASE_ERROR = 100, HOST_UNREACHABLE = 101, PERMISSION_DENIED = 103, FAILED_PARSE = 106,
    DNS_ERROR = 107, AUTH_FAILED = 108, HTTP_429 = 129, HTTP_500 = 150, TIMEOUT = 160,
    INTERNAL_ERROR = 170, UNCHECKED = 171, MISSING_PVL = 172,
    BASE_HARD_ERROR = 200, NOT_FOUND = 201, CONTENT_FAILURE = 202, BAD_USERNAME = 203,
    BAD_REMOTE_ID = 204, TEXT_NOT_FOUND = 205, BAD_ARGS = 206, CONTENT_MISSING = 207,
    TITLE_NOT_FOUND = 208, SERVICE_ERROR = 209, TOR_SKIPPED = 210, TOR_INCOMPATIBLE = 211,
    HTTP_300 = 230, HTTP_400 = 240, HTTP_OTHER = 260, EMPTY_JSON = 270,
    DELETED = 301, SERVICE_DEAD = 302, BAD_SIGNATURE = 303, BAD_API_URL = 304,
    UNKNOWN_TYPE = 305, NO_HINT = 306, BAD_HINT_TEXT = 307, INVALID_PVL = 308,
}

impl ProofStatus {
    /// Temporary (network-ish) failures: `ProofErrorIsSoft`.
    pub fn is_soft(self) -> bool {
        (100..200).contains(&self.0)
    }
    /// `ProofErrorIsPvlBad`.
    pub fn is_pvl_bad(self) -> bool {
        self == Self::INVALID_PVL || self == Self::MISSING_PVL
    }
}

/// A failed proof check (`libkb.ProofError`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProofError {
    pub status: ProofStatus,
    pub desc: String,
}

impl ProofError {
    pub fn new(status: ProofStatus, desc: impl Into<String>) -> Self {
        ProofError {
            status,
            desc: desc.into(),
        }
    }
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (code={})", self.desc, self.status.0)
    }
}

type PResult<T> = Result<T, ProofError>;

fn invalid(m: impl fmt::Display) -> ProofError {
    ProofError::new(ProofStatus::INVALID_PVL, m.to_string())
}

/// Proof services PVL knows (`keybase1.ProofType`, lowercased in the kit).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Service {
    Keybase,
    Twitter,
    Github,
    Reddit,
    Coinbase,
    Hackernews,
    Facebook,
    GenericSocial,
    GenericWebSite,
    Dns,
    Pgp,
    Rooter,
}

impl Service {
    pub fn from_kit_name(s: &str) -> Option<Service> {
        Some(match s.to_ascii_lowercase().as_str() {
            "keybase" => Service::Keybase,
            "twitter" => Service::Twitter,
            "github" => Service::Github,
            "reddit" => Service::Reddit,
            "coinbase" => Service::Coinbase,
            "hackernews" => Service::Hackernews,
            "facebook" => Service::Facebook,
            "generic_social" => Service::GenericSocial,
            "generic_web_site" => Service::GenericWebSite,
            "dns" => Service::Dns,
            "pgp" => Service::Pgp,
            "rooter" => Service::Rooter,
            _ => return None,
        })
    }
    /// The `keybase1.ProofType` number.
    pub fn proof_type(self) -> i64 {
        match self {
            Service::Keybase => 1,
            Service::Twitter => 2,
            Service::Github => 3,
            Service::Reddit => 4,
            Service::Coinbase => 5,
            Service::Hackernews => 6,
            Service::Facebook => 8,
            Service::GenericSocial => 9,
            Service::GenericWebSite => 1000,
            Service::Dns => 1001,
            Service::Pgp => 1002,
            Service::Rooter => 100001,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Parsing (pvl/parse.go)

#[derive(Clone, Debug)]
enum Sel {
    Index(i64),
    Key(String),
    All,
    Contents,
}

fn parse_selector(v: &Json) -> Result<Sel, String> {
    if let Some(i) = v.as_i64() {
        return Ok(Sel::Index(i));
    }
    if let Some(s) = v.as_str() {
        return Ok(Sel::Key(s.to_string()));
    }
    let m = v.as_object().ok_or("invalid selector (not dict)")?;
    let mut flags = HashMap::new();
    for (k, v) in m {
        flags.insert(
            k.as_str(),
            v.as_bool().ok_or("invalid selector (not dict)")?,
        );
    }
    if flags.get("all") == Some(&true) {
        return Ok(Sel::All);
    }
    if flags.get("contents") == Some(&true) {
        return Ok(Sel::Contents);
    }
    Err("invalid selector (not recognized)".into())
}

#[derive(Clone, Debug)]
struct ErrSpec {
    status: ProofStatus,
    desc: String,
}

#[derive(Clone, Debug)]
enum Op {
    AssertRegexMatch {
        pattern: String,
        case_insensitive: bool,
        multiline: bool,
        from: String,
        negate: bool,
    },
    AssertFindBase64 {
        needle: String,
        haystack: String,
    },
    AssertCompare {
        cmp: String,
        a: String,
        b: String,
    },
    WhitespaceNormalize {
        from: String,
        into: String,
    },
    RegexCapture {
        pattern: String,
        multiline: bool,
        case_insensitive: bool,
        from: String,
        into: Vec<String>,
    },
    ReplaceAll {
        old: String,
        new: String,
        from: String,
        into: String,
    },
    ParseUrl {
        from: String,
        path: String,
        host: String,
        scheme: String,
    },
    Fetch {
        kind: String,
        from: String,
        into: String,
    },
    ParseHtml {
        from: String,
    },
    SelectorJson {
        selectors: Vec<Sel>,
        into: String,
    },
    SelectorCss {
        selectors: Vec<Sel>,
        attr: String,
        data: bool,
        multi: bool,
        into: String,
    },
    Fill {
        with: String,
        into: String,
    },
}

#[derive(Clone, Debug)]
struct Instr {
    op: Op,
    error: Option<ErrSpec>,
}

const VARIANTS: [&str; 12] = [
    "assert_regex_match",
    "assert_find_base64",
    "assert_compare",
    "whitespace_normalize",
    "regex_capture",
    "replace_all",
    "parse_url",
    "fetch",
    "parse_html",
    "selector_json",
    "selector_css",
    "fill",
];

/// Typed field access with Go `encoding/json` strictness: absent/null = zero value, wrong type =
/// error.
struct Fields<'a>(&'a serde_json::Map<String, Json>);

impl Fields<'_> {
    fn get(&self, k: &str) -> Option<&Json> {
        self.0.get(k).filter(|v| !v.is_null())
    }
    fn s(&self, k: &str) -> Result<String, String> {
        match self.get(k) {
            None => Ok(String::new()),
            Some(v) => v
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("field {k} is not a string")),
        }
    }
    fn b(&self, k: &str) -> Result<bool, String> {
        match self.get(k) {
            None => Ok(false),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| format!("field {k} is not a bool")),
        }
    }
    fn strs(&self, k: &str) -> Result<Vec<String>, String> {
        match self.get(k) {
            None => Ok(Vec::new()),
            Some(v) => v
                .as_array()
                .ok_or_else(|| format!("field {k} is not a list"))?
                .iter()
                .map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| format!("field {k} is not a string list"))
                })
                .collect(),
        }
    }
    fn sels(&self, k: &str) -> Result<Vec<Sel>, String> {
        match self.get(k) {
            None => Ok(Vec::new()),
            Some(v) => v
                .as_array()
                .ok_or_else(|| format!("field {k} is not a list"))?
                .iter()
                .map(parse_selector)
                .collect(),
        }
    }
    fn error(&self) -> Result<Option<ErrSpec>, String> {
        let Some(v) = self.get("error") else {
            return Ok(None);
        };
        let a = v.as_array().ok_or("error must be a list of strings")?;
        let ss: Vec<&str> = a
            .iter()
            .map(|x| x.as_str().ok_or("error must be a list of strings"))
            .collect::<Result<_, _>>()?;
        if ss.len() != 2 {
            return Err("error desc must be of length 2".into());
        }
        let status = ProofStatus::from_name(ss[0])
            .ok_or_else(|| format!("unrecognized proof status '{}'", ss[0]))?;
        Ok(Some(ErrSpec {
            status,
            desc: ss[1].to_string(),
        }))
    }
}

fn parse_instr(v: &Json) -> Result<Instr, String> {
    let m = v.as_object().ok_or("instruction is not an object")?;
    let present: Vec<&str> = VARIANTS
        .iter()
        .copied()
        .filter(|k| m.get(*k).is_some_and(|x| !x.is_null()))
        .collect();
    if present.len() != 1 {
        return Err(format!(
            "{} != 1 variants appeared in instruction",
            present.len()
        ));
    }
    let name = present[0];
    let body = m[name]
        .as_object()
        .ok_or_else(|| format!("{name} is not an object"))?;
    let f = Fields(body);
    let op = match name {
        "assert_regex_match" => Op::AssertRegexMatch {
            pattern: f.s("pattern")?,
            case_insensitive: f.b("case_insensitive")?,
            multiline: f.b("multiline")?,
            from: f.s("from")?,
            negate: f.b("negate")?,
        },
        "assert_find_base64" => Op::AssertFindBase64 {
            needle: f.s("needle")?,
            haystack: f.s("haystack")?,
        },
        "assert_compare" => Op::AssertCompare {
            cmp: f.s("cmp")?,
            a: f.s("a")?,
            b: f.s("b")?,
        },
        "whitespace_normalize" => Op::WhitespaceNormalize {
            from: f.s("from")?,
            into: f.s("into")?,
        },
        "regex_capture" => Op::RegexCapture {
            pattern: f.s("pattern")?,
            multiline: f.b("multiline")?,
            case_insensitive: f.b("case_insensitive")?,
            from: f.s("from")?,
            into: f.strs("into")?,
        },
        "replace_all" => Op::ReplaceAll {
            old: f.s("old")?,
            new: f.s("new")?,
            from: f.s("from")?,
            into: f.s("into")?,
        },
        "parse_url" => Op::ParseUrl {
            from: f.s("from")?,
            path: f.s("path")?,
            host: f.s("host")?,
            scheme: f.s("scheme")?,
        },
        "fetch" => Op::Fetch {
            kind: f.s("kind")?,
            from: f.s("from")?,
            into: f.s("into")?,
        },
        "parse_html" => Op::ParseHtml { from: f.s("from")? },
        "selector_json" => Op::SelectorJson {
            selectors: f.sels("selectors")?,
            into: f.s("into")?,
        },
        "selector_css" => Op::SelectorCss {
            selectors: f.sels("selectors")?,
            attr: f.s("attr")?,
            data: f.b("data")?,
            multi: f.b("multi")?,
            into: f.s("into")?,
        },
        "fill" => Op::Fill {
            with: f.s("with")?,
            into: f.s("into")?,
        },
        _ => unreachable!(),
    };
    Ok(Instr {
        op,
        error: f.error()?,
    })
}

type Script = Vec<Instr>;

/// A parsed PVL document (one kit table entry).
#[derive(Clone, Debug)]
pub struct Pvl {
    version: i64,
    services: HashMap<Service, Vec<Script>>,
}

impl Pvl {
    /// Parse a PVL document (`pvl.parse`): `pvl_version` and `revision` are required; every
    /// service's scripts must parse (unknown services are parsed, then dropped).
    pub fn parse(v: &Json) -> Result<Pvl, String> {
        let m = v.as_object().ok_or("pvl is not an object")?;
        let int = |k: &str| -> Result<Option<i64>, String> {
            match m.get(k) {
                None => Ok(None),
                Some(x) => x
                    .as_i64()
                    .map(Some)
                    .ok_or_else(|| format!("{k} is not an int")),
            }
        };
        let version = int("pvl_version")?.ok_or("pvl_version required")?;
        int("revision")?.ok_or("revision required")?;
        let mut services = HashMap::new();
        if let Some(s) = m.get("services").filter(|s| !s.is_null()) {
            let s = s.as_object().ok_or("services is not an object")?;
            for (name, scripts) in s {
                let scripts: Vec<Script> = match scripts {
                    Json::Null => Vec::new(),
                    Json::Array(a) => a
                        .iter()
                        .map(|script| match script {
                            Json::Null => Ok(Vec::new()),
                            Json::Array(ins) => ins.iter().map(parse_instr).collect(),
                            _ => Err("script is not a list".to_string()),
                        })
                        .collect::<Result<_, _>>()?,
                    _ => return Err(format!("scripts of {name} are not a list")),
                };
                if let Some(svc) = Service::from_kit_name(name) {
                    services.insert(svc, scripts);
                }
            }
        }
        Ok(Pvl { version, services })
    }

    /// The service's scripts (`chunkGetScripts`).
    fn scripts(&self, service: Service) -> PResult<&Vec<Script>> {
        self.services
            .get(&service)
            .ok_or_else(|| invalid(format!("No entry for service: {service:?}")))
    }
}

/// Supported PVL version (`pvl.SupportedVersion`).
pub const SUPPORTED_VERSION: i64 = 1;

/// Verify and unpack a kit reply (`merkle/pvl` or `merkle/proof_params`): `hex(SHA512(kit_json))`
/// must be `hash` (from the Merkle root), and the table entry for version 1 is returned.
pub fn open_kit(reply: &Json, hash: &str) -> Result<Json, String> {
    let kit = reply["kit_json"]
        .as_str()
        .ok_or("kit reply without kit_json")?;
    let got = hex::encode(crate::crypto::sha512(kit.as_bytes()));
    if !got.eq_ignore_ascii_case(hash) {
        return Err(format!("kit hash mismatch: {got} != {hash}"));
    }
    let k: Json = serde_json::from_str(kit).map_err(|e| format!("kit is not JSON: {e}"))?;
    let entry = &k["tab"]["1"];
    if entry.is_null() {
        return Err("kit has no entry for version 1".into());
    }
    Ok(entry.clone())
}

// ---------------------------------------------------------------------------------------------
// Network

/// What [`check_proof`] needs from the outside world.
pub trait Net: Sync {
    /// GET `url`; the body of a 200 reply. Errors map as `libkb.XapiError` (see [`http_error`]).
    fn get(&self, url: &str) -> impl Future<Output = PResult<String>> + Send;
    /// The TXT records of `domain` (each record's strings concatenated).
    fn txt(&self, domain: &str) -> impl Future<Output = Result<Vec<String>, String>> + Send;
}

/// `libkb.XapiError` for an HTTP status other than 200.
pub fn http_error(status: u16, reason: &str, url: &str) -> ProofError {
    let code = match status / 100 {
        3 => ProofStatus::HTTP_300,
        4 if status == 429 => ProofStatus::HTTP_429,
        4 => ProofStatus::HTTP_400,
        5 => ProofStatus::HTTP_500,
        _ => ProofStatus::HTTP_OTHER,
    };
    let _ = url;
    ProofError::new(code, format!("{status} {reason}").trim_end().to_string())
}

// ---------------------------------------------------------------------------------------------
// Interpreter (pvl/interp.go)

/// What PVL needs to know about a proof (`pvl.ProofInfo`).
#[derive(Clone, Debug, Default)]
pub struct ProofInfo {
    /// The proof link's signature body (decoded NaCl packet or dearmored PGP message).
    pub sig_body: Vec<u8>,
    pub username: String,
    pub remote_username: String,
    pub hostname: String,
    /// `http:`/`https:` for web proofs.
    pub protocol: String,
    /// The sig hint's `api_url`.
    pub api_url: String,
}

/// `SigID.ToMediumID`: url-safe base64 (no padding) of the 32-byte sig id.
pub fn sig_id_medium(base: &[u8; 32]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(base)
}

/// `SigID.ToShortID`: url-safe base64 (no padding) of the first 27 bytes.
pub fn sig_id_short(base: &[u8; 32]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&base[..27])
}

#[derive(Default)]
struct Regs {
    m: HashMap<String, String>,
    banned: HashSet<String>,
}

fn valid_reg(k: &str) -> PResult<()> {
    if !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        Ok(())
    } else {
        Err(invalid(format!("invalid register name '{k}'")))
    }
}

impl Regs {
    fn get(&self, k: &str) -> PResult<String> {
        valid_reg(k)?;
        if self.banned.contains(k) {
            return Err(invalid(format!("banned key '{k}'")));
        }
        self.m
            .get(k)
            .cloned()
            .ok_or_else(|| invalid(format!("register '{k}' is not set")))
    }
    fn set(&mut self, k: &str, v: impl Into<String>) -> PResult<()> {
        valid_reg(k)?;
        if self.banned.contains(k) {
            return Err(invalid(format!("banned key '{k}'")));
        }
        if self.m.contains_key(k) {
            return Err(invalid(format!("register '{k}' was already set")));
        }
        self.m.insert(k.to_string(), v.into());
        Ok(())
    }
    fn ban(&mut self, k: &str) -> PResult<()> {
        valid_reg(k)?;
        if self.banned.contains(k) || self.m.contains_key(k) {
            return Err(invalid(format!("cannot ban register '{k}'")));
        }
        self.banned.insert(k.to_string());
        Ok(())
    }
}

enum Fetched {
    Text,
    Json(Json),
    Html(String),
}

struct State {
    service: Service,
    regs: Regs,
    sig: Vec<u8>,
    fetched: Option<Fetched>,
}

/// `%{name}` substitution (`substituteInner`); with `escape`, values are regex-escaped.
fn substitute(template: &str, regs: &Regs, escape: bool) -> PResult<String> {
    let re = regex::Regex::new(r"%\{[0-9A-Za-z_]*\}").unwrap();
    let mut err = None;
    let out = re.replace_all(template, |c: &regex::Captures| {
        let tag = &c[0];
        match regs.get(&tag[2..tag.len() - 1]) {
            Ok(v) if escape => regex::escape(&v),
            Ok(v) => v,
            Err(e) => {
                err.get_or_insert(invalid(format!("Invalid substitution: {}", e.desc)));
                String::new()
            }
        }
    });
    match err {
        Some(e) => Err(e),
        None => Ok(out.into_owned()),
    }
}

fn build_regex(
    template: &str,
    case_insensitive: bool,
    multiline: bool,
    regs: &Regs,
) -> PResult<regex::Regex> {
    if !template.starts_with('^') {
        return Err(invalid(format!(
            "Could not build regex: must start with '^' ({template})"
        )));
    }
    if !template.ends_with('$') {
        return Err(invalid(format!(
            "Could not build regex: must end with '$' ({template})"
        )));
    }
    let mut opts = String::new();
    if case_insensitive {
        opts.push('i');
    }
    if multiline {
        opts.push('m');
    }
    let prefix = if opts.is_empty() {
        String::new()
    } else {
        format!("(?{opts})")
    };
    let pattern = format!("{prefix}{}", substitute(template, regs, true)?);
    regex::Regex::new(&pattern)
        .map_err(|e| invalid(format!("Could not compile regex: {e} ({template})")))
}

/// `libkb.WhitespaceNormalize` (Go's `\s` is ASCII whitespace).
pub fn whitespace_normalize(s: &str) -> String {
    s.split(['\t', '\n', '\x0c', '\r', ' '])
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `libkb.FindBase64Block`: some run of base64-only lines decodes to `needle`.
pub fn find_base64_block(haystack: &str, needle: &[u8]) -> bool {
    let line_re =
        regex::Regex::new(r"^[\t\n\x0c\r ]*(([a-zA-Z0-9/+_-]+)(={0,3}))[\t\n\x0c\r ]*$").unwrap();
    let lines: Vec<&str> = haystack.split('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let mut parts = String::new();
        let mut started = false;
        while i < lines.len() {
            match line_re.captures(lines[i]) {
                Some(c) => {
                    started = true;
                    parts.push_str(&c[1]);
                    if !c[3].is_empty() {
                        i += 1;
                        break;
                    }
                }
                None if started => break,
                None => {}
            }
            i += 1;
        }
        if !parts.is_empty()
            && base64::engine::general_purpose::STANDARD
                .decode(&parts)
                .is_ok_and(|b| b == needle)
        {
            return true;
        }
    }
    false
}

fn cicmp(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase()
}

/// `pyindex`: python-style index into a sequence of `len`.
fn pyindex(i: i64, len: usize) -> Option<usize> {
    let len = len as i64;
    if len <= 0 {
        return None;
    }
    let i = if i < 0 { len + i } else { i };
    (0..len).contains(&i).then_some(i as usize)
}

/// `jsonhelpers.AtSelectorPath`.
fn json_select<'a>(v: &'a Json, sels: &[Sel], out: &mut Vec<&'a Json>) -> PResult<()> {
    let Some((sel, rest)) = sels.split_first() else {
        out.push(v);
        return Ok(());
    };
    match sel {
        Sel::Index(i) => {
            if let Some(a) = v.as_array()
                && let Some(i) = pyindex(*i, a.len())
            {
                json_select(&a[i], rest, out)?;
            }
            Ok(())
        }
        Sel::Key(k) => {
            if let Some(x) = v.as_object().and_then(|o| o.get(k)) {
                json_select(x, rest, out)?;
            }
            Ok(())
        }
        Sel::All => {
            let children: Vec<&Json> = match v {
                Json::Object(o) => o.values().collect(),
                Json::Array(a) => a.iter().collect(),
                _ => return Ok(()),
            };
            for c in children {
                json_select(c, rest, out)?;
            }
            Ok(())
        }
        Sel::Contents => Err(invalid("Invalid json selector: contents")),
    }
}

/// `jsonhelpers.JSONStringSimple`.
fn json_simple(v: &Json) -> Option<String> {
    match v {
        Json::Number(n) => n
            .as_i64()
            .map(|i| i.to_string())
            .or_else(|| n.as_u64().map(|u| u.to_string()))
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.fract() == 0.0 && f.abs() < 9.2e18)
                    .map(|f| (f as i64).to_string())
            }),
        Json::String(s) => Some(s.clone()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

enum CssOut {
    Text,
    Attr(String),
    Data,
}

/// Run CSS selectors like goquery (`Find` = matching descendants, `Eq` = python index,
/// `Contents` = children incl. text nodes). Returns the number of selected nodes and the joined
/// text/attribute/data of the selection.
fn css_select(html: &str, sels: &[Sel], out: CssOut) -> PResult<(usize, String)> {
    use ego_tree::NodeId;
    use scraper::{ElementRef, Html, Node, Selector};
    if sels.is_empty() {
        return Err(invalid("CSS selectors array must not be empty"));
    }
    let doc = Html::parse_document(html);
    let mut sel: Vec<NodeId> = vec![doc.tree.root().id()];
    for s in sels {
        sel = match s {
            Sel::Index(i) => pyindex(*i, sel.len())
                .map(|i| vec![sel[i]])
                .unwrap_or_default(),
            Sel::Key(css) => {
                // goquery: an invalid selector matches nothing.
                let Ok(selector) = Selector::parse(css) else {
                    sel = Vec::new();
                    continue;
                };
                let mut seen = HashSet::new();
                let mut next = Vec::new();
                for id in &sel {
                    let node = doc.tree.get(*id).unwrap();
                    for d in node.descendants().skip(1) {
                        if let Some(e) = ElementRef::wrap(d)
                            && selector.matches(&e)
                            && seen.insert(d.id())
                        {
                            next.push(d.id());
                        }
                    }
                }
                next
            }
            Sel::Contents => sel
                .iter()
                .flat_map(|id| doc.tree.get(*id).unwrap().children().map(|c| c.id()))
                .collect(),
            Sel::All => {
                return Err(invalid(
                    "CSS selector entry must be a string, int, or 'contents'",
                ));
            }
        };
    }
    let text_of = |id: NodeId| -> String {
        let n = doc.tree.get(id).unwrap();
        n.descendants()
            .filter_map(|d| match d.value() {
                Node::Text(t) => Some(t.text.to_string()),
                _ => None,
            })
            .collect()
    };
    let parts: Vec<String> = sel
        .iter()
        .filter_map(|id| {
            let n = doc.tree.get(*id).unwrap();
            match &out {
                CssOut::Text => Some(text_of(*id)),
                CssOut::Attr(a) => match n.value() {
                    Node::Element(e) => e.attr(a).map(str::to_string),
                    _ => None,
                },
                CssOut::Data => Some(match n.value() {
                    Node::Element(e) => e.name().to_string(),
                    Node::Text(t) => t.text.to_string(),
                    Node::Comment(c) => c.comment.to_string(),
                    _ => String::new(),
                }),
            }
        })
        .collect();
    Ok((sel.len(), parts.join(" ")))
}

/// Go's `url.Parse` fields PVL uses: (scheme, host, path).
fn parse_url(s: &str) -> Option<(String, String, String)> {
    if s.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    let (scheme, rest) = match s.find(':') {
        Some(i)
            if i > 0
                && s[..i]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
                && s.as_bytes()[0].is_ascii_alphabetic() =>
        {
            (s[..i].to_string(), &s[i + 1..])
        }
        _ => (String::new(), s),
    };
    // Go unescapes the fragment and the path; bad escapes are parse errors.
    let (rest, frag) = rest.split_once('#').unwrap_or((rest, ""));
    percent_decode(frag)?;
    let rest = rest.split('?').next().unwrap_or("");
    let (host, path) = match rest.strip_prefix("//") {
        Some(r) => match r.find('/') {
            Some(i) => (r[..i].to_string(), r[i..].to_string()),
            None => (r.to_string(), String::new()),
        },
        None => (String::new(), rest.to_string()),
    };
    let host = host.rsplit('@').next().unwrap_or("").to_string();
    Some((scheme, host, percent_decode(&path)?))
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `validateDomain`: a bare host name (no port, path, user or IP; last label not numeric).
pub fn validate_domain(s: &str) -> bool {
    if s.is_empty()
        || s.chars()
            .any(|c| c.is_control() || c.is_whitespace() || "/?#@:%\\[]".contains(c))
    {
        return false;
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let last = s.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    last.chars().any(|c| !c.is_ascii_digit())
}

/// `validateProtocol` with `[http, https]`: the canonical protocol.
pub fn web_protocol(s: &str) -> Option<&'static str> {
    match s {
        "http" | "http:" | "http://" => Some("http"),
        "https" | "https:" | "https://" => Some("https"),
        _ => None,
    }
}

fn validate_script(script: &Script, service: Service) -> PResult<()> {
    let mut mode: Option<&str> = (service == Service::Dns).then_some("dns");
    if script.is_empty() {
        return Err(invalid("Empty script"));
    }
    for ins in script {
        match &ins.op {
            Op::Fetch { kind, .. } => {
                if service == Service::Dns {
                    return Err(invalid("DNS script cannot contain fetch instruction"));
                }
                if mode.is_some() {
                    return Err(invalid("Script cannot contain multiple fetch instructions"));
                }
                match kind.as_str() {
                    "string" | "html" | "json" => mode = Some(kind.as_str()),
                    k => return Err(invalid(format!("Unsupported fetch type: {k}"))),
                }
            }
            Op::SelectorJson { .. } => match mode {
                _ if service == Service::Dns => {
                    return Err(invalid("DNS script cannot use json selector"));
                }
                None => return Err(invalid("Script cannot select before fetch")),
                Some(m) if m != "json" => {
                    return Err(invalid("Script contains json selector in non-html mode"));
                }
                _ => {}
            },
            Op::SelectorCss { attr, data, .. } if !attr.is_empty() && *data => {
                return Err(invalid(
                    "Script contains css selector with both 'attr' and 'data' set",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// `validateChunk`. As in Go, only the first script's validation result counts.
fn validate_chunk(pvl: &Pvl, service: Service) -> PResult<()> {
    if pvl.version != SUPPORTED_VERSION {
        return Err(invalid(format!(
            "PVL is for the wrong version {} != {SUPPORTED_VERSION}",
            pvl.version
        )));
    }
    let scripts = pvl.scripts(service)?;
    let Some(first) = scripts.first() else {
        return Err(invalid(format!(
            "Empty scripts list for service: {service:?}"
        )));
    };
    validate_script(first, service)
}

/// `pvl.CheckProof`: run the service's scripts on a proof.
pub async fn check_proof<N: Net>(
    pvl: &Result<Pvl, String>,
    service: Service,
    info: &ProofInfo,
    net: &N,
) -> PResult<()> {
    let r = check_inner(pvl, service, info, net).await;
    match r {
        Err(e) if e.status == ProofStatus::INVALID_PVL => Err(ProofError::new(
            ProofStatus::INVALID_PVL,
            "Invalid proof verification instructions! Let us know at https://github.com/keybase/keybase-issues/new",
        )),
        r => r,
    }
}

async fn check_inner<N: Net>(
    pvl: &Result<Pvl, String>,
    service: Service,
    info: &ProofInfo,
    net: &N,
) -> PResult<()> {
    let pvl = pvl
        .as_ref()
        .map_err(|e| invalid(format!("Could not parse pvl: {e}")))?;
    validate_chunk(pvl, service)?;
    if info.sig_body.is_empty() {
        return Err(ProofError::new(ProofStatus::BAD_SIGNATURE, "Bad signature"));
    }
    let scripts = pvl.scripts(service)?;
    let webish = matches!(service, Service::Dns | Service::GenericWebSite);
    if webish && !validate_domain(&info.hostname) {
        return Err(ProofError::new(
            ProofStatus::BAD_SIGNATURE,
            format!("Bad hostname in sig: {}", info.hostname),
        ));
    }
    if service == Service::GenericWebSite && web_protocol(&info.protocol).is_none() {
        return Err(ProofError::new(
            ProofStatus::BAD_SIGNATURE,
            format!("Bad protocol in sig: {}", info.protocol),
        ));
    }
    let sig_id = sha256(&info.sig_body);
    let new_state = || -> PResult<State> {
        let mut regs = Regs::default();
        regs.set("hint_url", &info.api_url)?;
        if webish {
            regs.ban("username_service")?;
        } else {
            regs.set("username_service", &info.remote_username)?;
        }
        regs.set("username_keybase", &info.username)?;
        regs.set("sig", b64_encode(&info.sig_body))?;
        regs.set("sig_id_medium", sig_id_medium(&sig_id))?;
        regs.set("sig_id_short", sig_id_short(&sig_id))?;
        if webish {
            regs.set("hostname", &info.hostname)?;
        } else {
            regs.ban("hostname")?;
        }
        if service == Service::GenericWebSite {
            regs.set("protocol", web_protocol(&info.protocol).unwrap_or_default())?;
        } else {
            regs.ban("protocol")?;
        }
        Ok(State {
            service,
            regs,
            sig: info.sig_body.clone(),
            fetched: None,
        })
    };

    let mut errs: Vec<ProofError> = Vec::new();
    if service == Service::Dns {
        if let Err(e) = run_dns(&info.hostname, scripts, &new_state, &sig_id, net).await {
            errs.push(e);
        }
    } else {
        for script in scripts {
            match run_script(script, new_state()?, net).await {
                Ok(()) => return Ok(()),
                Err(e) => errs.push(e),
            }
        }
    }
    match errs.len() {
        0 => Ok(()),
        1 => Err(errs.remove(0)),
        _ => Err(ProofError::new(
            errs[0].status,
            "Multiple errors while verifying proof",
        )),
    }
}

async fn run_dns<N: Net>(
    domain: &str,
    scripts: &[Script],
    new_state: &impl Fn() -> PResult<State>,
    sig_id: &[u8; 32],
    net: &N,
) -> PResult<()> {
    let mut errs = Vec::new();
    for d in [domain.to_string(), format!("_keybase.{domain}")] {
        match run_dns_one(&d, scripts, new_state, sig_id, net).await {
            Ok(()) => return Ok(()),
            Err(e) => errs.push(e),
        }
    }
    let desc = errs
        .iter()
        .map(|e| e.desc.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    Err(ProofError::new(errs[0].status, desc))
}

async fn run_dns_one<N: Net>(
    domain: &str,
    scripts: &[Script],
    new_state: &impl Fn() -> PResult<State>,
    sig_id: &[u8; 32],
    net: &N,
) -> PResult<()> {
    let txts = net.txt(domain).await.map_err(|e| {
        ProofError::new(
            ProofStatus::DNS_ERROR,
            format!("DNS failure for {domain}: {e}"),
        )
    })?;
    for record in &txts {
        for script in scripts {
            let mut st = new_state()?;
            st.regs.set("txt", record.as_str())?;
            if run_script(script, st, net).await.is_ok() {
                return Ok(());
            }
        }
    }
    Err(ProofError::new(
        ProofStatus::NOT_FOUND,
        format!(
            "Checked {} TXT entries of {domain}, but didn't find signature keybase-site-verification={}",
            txts.len(),
            sig_id_medium(sig_id)
        ),
    ))
}

async fn run_script<N: Net>(script: &Script, mut st: State, net: &N) -> PResult<()> {
    if script.is_empty() {
        return Err(invalid("Empty scripts are not allowed."));
    }
    for ins in script {
        let r = match &ins.op {
            Op::Fetch { kind, from, into } => step_fetch(&mut st, kind, from, into, net).await,
            _ => step(&mut st, &ins.op),
        };
        if let Err(e) = r {
            return Err(custom_error(&st, ins.error.as_ref(), e));
        }
    }
    Ok(())
}

/// `replaceCustomError`.
fn custom_error(st: &State, spec: Option<&ErrSpec>, e: ProofError) -> ProofError {
    match spec {
        _ if e.status == ProofStatus::INVALID_PVL => e,
        None => e,
        Some(s) if s.status != e.status || s.desc != e.desc => {
            let desc = substitute(&s.desc, &st.regs, false).unwrap_or_else(|_| s.desc.clone());
            ProofError::new(s.status, desc)
        }
        Some(_) => e,
    }
}

async fn step_fetch<N: Net>(
    st: &mut State,
    kind: &str,
    from: &str,
    into: &str,
    net: &N,
) -> PResult<()> {
    if st.fetched.is_some() {
        return Err(invalid("Script cannot contain more than one fetch"));
    }
    if st.service == Service::Dns {
        return Err(invalid("Script cannot fetch in DNS mode"));
    }
    let url = st.regs.get(from)?;
    match kind {
        "string" => {
            let body = net.get(&url).await?;
            st.fetched = Some(Fetched::Text);
            st.regs.set(into, body)
        }
        "json" | "html" => {
            if !into.is_empty() {
                return Err(invalid(format!(
                    "{} fetch must not specify 'into' register",
                    kind.to_uppercase()
                )));
            }
            let body = net.get(&url).await?;
            st.fetched = Some(if kind == "json" {
                Fetched::Json(serde_json::from_str(&body).map_err(|e| {
                    ProofError::new(ProofStatus::INTERNAL_ERROR, format!("bad JSON: {e}"))
                })?)
            } else {
                Fetched::Html(body)
            });
            Ok(())
        }
        k => Err(invalid(format!("Unsupported fetch kind {k}"))),
    }
}

fn step(st: &mut State, op: &Op) -> PResult<()> {
    let content_failure = |m: String| ProofError::new(ProofStatus::CONTENT_FAILURE, m);
    match op {
        Op::AssertRegexMatch {
            pattern,
            case_insensitive,
            multiline,
            from,
            negate,
        } => {
            let s = st.regs.get(from)?;
            let re = build_regex(pattern, *case_insensitive, *multiline, &st.regs)?;
            if re.is_match(&s) == *negate {
                let not = if *negate { "" } else { "not " };
                return Err(content_failure(format!("Regex did {not}match ({pattern})")));
            }
            Ok(())
        }
        Op::AssertFindBase64 { needle, haystack } => {
            if needle != "sig" {
                return Err(invalid("Can only assert_find_base64 for sig"));
            }
            let h = st.regs.get(haystack)?;
            if find_base64_block(&h, &st.sig) {
                Ok(())
            } else {
                Err(ProofError::new(
                    ProofStatus::TEXT_NOT_FOUND,
                    "Signature not found",
                ))
            }
        }
        Op::AssertCompare { cmp, a, b } => {
            let (x, y) = (st.regs.get(a)?, st.regs.get(b)?);
            let same = match cmp.as_str() {
                "exact" => x == y,
                "cicmp" => cicmp(&x, &y),
                "stripdots-then-cicmp" => cicmp(&x.replace('.', ""), &y.replace('.', "")),
                c => return Err(invalid(format!("Unsupported comparison method: '{c}'"))),
            };
            if same {
                Ok(())
            } else {
                Err(content_failure(format!(
                    "Comparison ({cmp}) failed '{x}' != '{y}'"
                )))
            }
        }
        Op::WhitespaceNormalize { from, into } => {
            let s = st.regs.get(from)?;
            st.regs.set(into, whitespace_normalize(&s))
        }
        Op::RegexCapture {
            pattern,
            multiline,
            case_insensitive,
            from,
            into,
        } => {
            let s = st.regs.get(from)?;
            let re = build_regex(pattern, *case_insensitive, *multiline, &st.regs)?;
            if into.is_empty() {
                return Err(invalid("Into list cannot be empty"));
            }
            let caps = re.captures(&s);
            let groups = re.captures_len() - 1;
            let Some(caps) = caps.filter(|_| groups >= into.len()) else {
                return Err(content_failure(format!(
                    "Regex capture did not match enough groups ({pattern})"
                )));
            };
            for (i, reg) in into.iter().enumerate() {
                let v = caps.get(i + 1).map_or("", |m| m.as_str()).to_string();
                st.regs.set(reg, v)?;
            }
            Ok(())
        }
        Op::ReplaceAll {
            old,
            new,
            from,
            into,
        } => {
            let s = st.regs.get(from)?;
            let r = if old.is_empty() {
                go_replace_empty(&s, new)
            } else {
                s.replace(old.as_str(), new)
            };
            st.regs.set(into, r)
        }
        Op::ParseUrl {
            from,
            path,
            host,
            scheme,
        } => {
            let s = st.regs.get(from)?;
            let (sch, h, p) = parse_url(&s).ok_or_else(|| {
                ProofError::new(
                    ProofStatus::FAILED_PARSE,
                    format!("Could not parse url: '{s}'"),
                )
            })?;
            if !path.is_empty() {
                st.regs.set(path, p)?;
            }
            if !host.is_empty() {
                st.regs.set(host, h)?;
            }
            if !scheme.is_empty() {
                st.regs.set(scheme, sch)?;
            }
            Ok(())
        }
        Op::Fetch { .. } => unreachable!("handled by run_script"),
        Op::ParseHtml { from } => {
            let s = st.regs.get(from)?;
            st.fetched = Some(Fetched::Html(s));
            Ok(())
        }
        Op::SelectorJson { selectors, into } => {
            let Some(Fetched::Json(doc)) = &st.fetched else {
                return Err(invalid(
                    "Cannot use json selector with non-json fetch result",
                ));
            };
            if selectors.is_empty() {
                return Err(invalid(
                    "Json selector list must contain at least 1 element",
                ));
            }
            let mut found = Vec::new();
            json_select(doc, selectors, &mut found)?;
            let results: Vec<String> = found.into_iter().filter_map(json_simple).collect();
            if results.is_empty() {
                return Err(content_failure(
                    "Json selector did not match any values".into(),
                ));
            }
            st.regs.set(into, results.join(" "))
        }
        Op::SelectorCss {
            selectors,
            attr,
            data,
            multi,
            into,
        } => {
            let Some(Fetched::Html(html)) = &st.fetched else {
                return Err(invalid(
                    "Cannot use css selector with non-html fetch result",
                ));
            };
            let out = if !attr.is_empty() {
                CssOut::Attr(attr.clone())
            } else if *data {
                CssOut::Data
            } else {
                CssOut::Text
            };
            let (n, res) = css_select(html, selectors, out)?;
            if n < 1 {
                return Err(content_failure("No elements matched by selector".into()));
            }
            if n > 1 && !multi {
                return Err(content_failure(
                    "CSS selector matched too many elements".into(),
                ));
            }
            st.regs.set(into, res)
        }
        Op::Fill { with, into } => {
            let s = substitute(with, &st.regs, false)
                .map_err(|e| invalid(format!("Could not fill variable ({into}): {}", e.desc)))?;
            st.regs.set(into, s)
        }
    }
}

/// Go's `strings.ReplaceAll` with an empty `old`: insert `new` around every rune.
fn go_replace_empty(s: &str, new: &str) -> String {
    let mut out = String::from(new);
    for c in s.chars() {
        out.push(c);
        out.push_str(new);
    }
    out
}

/// Decode a sig as Go's `libkb.OpenSig` does: armored PGP, else base64 NaCl. Returns the body.
pub fn open_sig(armored: &str) -> Option<Vec<u8>> {
    if armored.contains("BEGIN PGP") {
        crate::pgp::dearmor(armored).ok()
    } else {
        b64_decode(armored).ok().filter(|b| !b.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Stub {
        url: String,
        body: Option<String>,
        dns: HashMap<String, Vec<String>>,
        fetched: Mutex<Vec<String>>,
    }

    impl Net for Stub {
        async fn get(&self, url: &str) -> PResult<String> {
            self.fetched.lock().unwrap().push(url.to_string());
            match &self.body {
                Some(b) if url == self.url => Ok(b.clone()),
                _ => Err(http_error(404, "Not Found", url)),
            }
        }
        async fn txt(&self, domain: &str) -> Result<Vec<String>, String> {
            match self.dns.get(domain) {
                Some(t) if t.len() == 1 && t[0] == "ERROR" => Err("fake dns error".into()),
                Some(t) => Ok(t.clone()),
                None => Ok(Vec::new()),
            }
        }
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    /// Go's own interpreter unit cases (pvl/interp_test.go), extracted to JSON.
    #[test]
    fn go_interp_cases() {
        let cases: Vec<Json> =
            serde_json::from_str(include_str!("../tests/data/pvl/go_interp_cases.json")).unwrap();
        assert!(cases.len() >= 100);
        for c in &cases {
            let name = c["name"].as_str().unwrap();
            let service = Service::from_kit_name(c["service"].as_str().unwrap()).unwrap();
            let pvl_str = match c["prepvlstr"].as_str().filter(|s| !s.is_empty()) {
                Some(s) => s.to_string(),
                None => {
                    let mut services = serde_json::Map::new();
                    for (k, v) in c["prepvl"].as_object().unwrap() {
                        let scripts: Json = serde_json::from_str(v.as_str().unwrap()).unwrap();
                        services.insert(k.to_lowercase(), scripts);
                    }
                    serde_json::json!({"pvl_version": 1, "revision": 1, "services": services})
                        .to_string()
                }
            };
            let pvl = serde_json::from_str::<Json>(&pvl_str)
                .map_err(|e| e.to_string())
                .and_then(|j| Pvl::parse(&j));
            let pi = &c["proofinfo"];
            let s = |k: &str| pi[k].as_str().unwrap_or_default().to_string();
            let info = ProofInfo {
                sig_body: open_sig(&s("ArmoredSig")).unwrap_or_default(),
                username: s("Username"),
                remote_username: s("RemoteUsername"),
                hostname: s("Hostname"),
                protocol: s("Protocol"),
                api_url: s("APIURL"),
            };
            let url = c["urloverride"]
                .as_str()
                .filter(|u| !u.is_empty())
                .map_or_else(|| info.api_url.clone(), str::to_string);
            let body = match c["restype"].as_str().unwrap_or_default() {
                "json" => c["resjson"].as_str(),
                "html" => c["reshtml"].as_str(),
                "text" => c["restext"].as_str(),
                _ => None,
            };
            let stub = Stub {
                url,
                body: body.map(str::to_string),
                dns: serde_json::from_value(c["resdns"].clone()).unwrap_or_default(),
                fetched: Mutex::new(Vec::new()),
            };
            let r = block_on(check_proof(&pvl, service, &info, &stub));
            let should = c["shouldwork"].as_bool().unwrap();
            match r {
                Ok(()) => assert!(should, "{name}: should have failed"),
                Err(e) => {
                    assert!(!should, "{name}: failed: {e}");
                    let want = c["errstatus"].as_str().unwrap_or_default();
                    if !want.is_empty() {
                        assert_eq!(e.status.name(), want, "{name}: {e}");
                    } else {
                        assert_ne!(e.status, ProofStatus::INVALID_PVL, "{name}: {e}");
                    }
                    let want = c["errstr"].as_str().unwrap_or_default();
                    if !want.is_empty() {
                        assert_eq!(e.desc, want, "{name}");
                    }
                }
            }
        }
    }

    #[test]
    fn live_kit_parses() {
        let reply: Json =
            serde_json::from_str(include_str!("../tests/data/pvl/kit_reply.json")).unwrap();
        let hash = reply["hash"].as_str().unwrap();
        let entry = open_kit(&reply, hash).unwrap();
        let pvl = Pvl::parse(&entry).unwrap();
        for s in [
            Service::Twitter,
            Service::Github,
            Service::Reddit,
            Service::Hackernews,
            Service::Dns,
            Service::GenericWebSite,
        ] {
            validate_chunk(&pvl, s).unwrap();
        }
        assert!(open_kit(&reply, &"0".repeat(128)).is_err());
    }

    #[test]
    fn helpers() {
        assert_eq!(whitespace_normalize("  a \n\t b  c\n"), "a b c");
        assert!(validate_domain("keybase.io"));
        assert!(validate_domain("keybase.io."));
        for bad in [
            "", "8.8.8.8", "a.b/c", "a:80", "u@a.b", "a.b?x", "1.2.3.4.", "::1",
        ] {
            assert!(!validate_domain(bad), "{bad}");
        }
        assert_eq!(pyindex(-1, 3), Some(2));
        assert_eq!(pyindex(3, 3), None);
        assert_eq!(
            parse_url("https://x.com/a%20b?q").unwrap(),
            ("https".into(), "x.com".into(), "/a b".into())
        );
        let sig = vec![1u8, 2, 3, 4, 5, 6];
        assert!(find_base64_block("x.\n  AQID\nBAUG\ny.", &sig));
        assert!(!find_base64_block("x.\nAQ==\nIDBAUG\ny.", &sig));
    }
}
