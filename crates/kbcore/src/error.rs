use std::fmt;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("decode: {0}")]
    Decode(String),
    /// A deterministic local refusal before posting a text (including encoded mentions).
    #[error("the message exceeds Keybase's text or encrypted-body byte limit")]
    MessageTooLong,
    /// A locally checked reply target cannot be used; no post was attempted.
    #[error("the reply target is missing, deleted, exploded, or could not be verified")]
    ReplyUnavailable,
    /// A restricted-bot route cannot use exploding messages; refused before posting.
    #[error("exploding messages a restricted bot should receive are not supported; edit the message, its timer, or the conversation's retention policy before sending")]
    ExplodingBotUnsupported,
    #[error("vault: {0}")]
    Vault(String),
    #[error("wrong password or corrupted vault")]
    VaultAuth,
    /// Another process holds the vault's lock.
    #[error("the vault is in use by another rustkeybase/kbcli process")]
    VaultInUse,
    #[error("sigchain: {0}")]
    Chain(String),
    /// A TOFU pin (eldest key, team genesis, chain tail) does not match what the server sent.
    #[error("pinned identity changed: {0}")]
    PinMismatch(String),
    /// The Merkle tree (root signature, skip pointers, paths, leaves) does not vouch for what the
    /// server sent.
    #[error("merkle: {0}")]
    Merkle(String),
    #[error("team: {0}")]
    Team(String),
    #[error("per-user key: {0}")]
    Puk(String),
    /// An ephemeral (exploding-message) key is missing, expired or invalid.
    #[error("{0}")]
    Ephemeral(String),
    #[error("login: {0}")]
    Login(String),
    /// The service definitively reports that an account does not exist or was deleted.
    #[error("the Keybase account was not found or was deleted")]
    AccountUnavailable,
    #[error("identify: {0}")]
    Identify(String),
    #[error("device: {0}")]
    Device(String),
    /// A verified snapshot no longer authorizes this vault's own device.
    #[error("this Keybase device or paper key is revoked or no longer authorized")]
    DeviceRevoked,
    /// The local message cache (a damaged or rolled-back file, or a write that failed).
    #[error("message cache: {0}")]
    Cache(String),
    #[error("api {endpoint}: {status}")]
    Api { endpoint: String, status: ApiStatus },
    #[error("http {endpoint}: {source}")]
    Http {
        endpoint: String,
        source: reqwest::Error,
    },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    /// What kind of error this is, for logs: built only from fixed names, numbers and an
    /// allowlisted operation name, never from text of a server, the OS, a user or a path.
    pub fn kind(&self) -> String {
        match self {
            Error::Crypto(_) => "crypto".into(),
            Error::Decode(_) => "decode".into(),
            Error::MessageTooLong => "message size".into(),
            Error::ReplyUnavailable => "reply target unavailable".into(),
            Error::ExplodingBotUnsupported => "unsupported exploding bot message".into(),
            Error::Vault(_) => "vault".into(),
            Error::VaultAuth => "vault: wrong password or corrupted".into(),
            Error::VaultInUse => "vault in use".into(),
            Error::Chain(_) => "sigchain verification".into(),
            Error::PinMismatch(_) => "pinned identity changed".into(),
            Error::Merkle(_) => "merkle verification".into(),
            Error::Team(_) => "team".into(),
            Error::Puk(_) => "per-user key".into(),
            Error::Ephemeral(_) => "ephemeral key".into(),
            Error::Login(_) => "login".into(),
            Error::AccountUnavailable => "account unavailable".into(),
            Error::Identify(_) => "identify".into(),
            Error::Device(_) => "device".into(),
            Error::DeviceRevoked => "own device revoked".into(),
            Error::Cache(_) => "message cache".into(),
            Error::Api { endpoint, status } => format!(
                "api {}: code {} (http {})",
                op_name(endpoint),
                status.code,
                status.http
            ),
            Error::Http { endpoint, source } => {
                let class = if source.is_timeout() {
                    "timeout".to_string()
                } else if source.is_connect() {
                    "connect".into()
                } else if let Some(s) = source.status() {
                    format!("status {}", s.as_u16())
                } else if source.is_body() || source.is_decode() {
                    "body".into()
                } else {
                    "request".into()
                };
                format!("http {}: {class}", op_name(endpoint))
            }
            Error::Io(e) => format!("io: {:?}", e.kind()),
        }
    }
}

/// An operation name for logs: endpoints are fixed API paths and RPC method names; anything
/// else (a URL, a query, an unexpected character) is not shown.
pub(crate) fn op_name(endpoint: &str) -> &str {
    let ok = !endpoint.is_empty()
        && endpoint.len() <= 64
        && endpoint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/- ".contains(&b))
        && !endpoint.contains("//");
    if ok { endpoint } else { "(operation)" }
}

/// The `status` object of a Keybase API reply.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct ApiStatus {
    pub code: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub desc: String,
    /// The HTTP status of the reply (not part of the JSON).
    #[serde(skip)]
    pub http: u16,
}

impl ApiStatus {
    /// The server answered normally (HTTP 2xx, a well-formed status) and refused the request:
    /// nothing was done. Transport errors, 5xx and malformed replies are not rejections.
    pub fn is_rejection(&self) -> bool {
        (200..300).contains(&self.http) && self.code > 0
    }

    /// A chat send refused because its locally cached key or retention state is stale.
    /// Reloading that state may permit one retry with the same outbox id. Other refusals,
    /// including permissions, throttling and authentication failures, must be returned.
    pub fn chat_state_can_refresh(&self) -> bool {
        // RPC statuses have no HTTP envelope. Never turn an HTTP refusal into a retry just
        // because its body happens to carry one of these application status codes.
        (self.http == 0 || (200..300).contains(&self.http))
            && matches!(
                self.code,
                2519 // SCChatEphemeralRetentionPolicyViolatedError
                | 2634 // SCTeamBadGeneration
                | 2900 // SCEphemeralKeyBadGeneration
                | 2905 // SCEphemeralPairwiseMACsMissingUIDs
            )
    }
}

impl fmt::Display for ApiStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "status {} {}", self.code, self.name)?;
        if !self.desc.is_empty() {
            write!(f, ": {}", self.desc)?;
        }
        Ok(())
    }
}

/// Shorthand constructors, so call sites stay compact.
pub(crate) fn crypto_err(m: impl fmt::Display) -> Error {
    Error::Crypto(m.to_string())
}
pub(crate) fn decode_err(m: impl fmt::Display) -> Error {
    Error::Decode(m.to_string())
}
pub(crate) fn chain_err(m: impl fmt::Display) -> Error {
    Error::Chain(m.to_string())
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        decode_err(e)
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn log_kinds_hide_details() {
        assert_eq!(op_name("https://s3.example/bucket/key?X-Amz-Signature=s"), "(operation)");
        assert_eq!(op_name("user/lookup?username=alice"), "(operation)");
        assert_eq!(op_name("chat.1.remote.getInboxRemote"), "chat.1.remote.getInboxRemote");
        assert_eq!(op_name("s3 PUT"), "s3 PUT");
        assert_eq!(Error::Team("alice is not a member".into()).kind(), "team");
        let e = Error::Api {
            endpoint: "user/lookup".into(),
            status: ApiStatus { code: 205, name: "NOT_FOUND".into(), desc: "alice".into(), http: 200 },
        };
        assert_eq!(e.kind(), "api user/lookup: code 205 (http 200)");
        let e = Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "/home/x/secret.txt"));
        assert_eq!(e.kind(), "io: NotFound");
    }

    #[test]
    fn chat_refresh_is_limited_to_recoverable_state_refusals() {
        // Names and descriptions are untrusted and do not influence retry decisions.
        for http in [0, 200, 201] {
            for code in [2519, 2634, 2900, 2905] {
                assert!(ApiStatus { code, http, ..Default::default() }.chat_state_can_refresh());
            }
            for code in [0, 202, 210, 602, 2501, 2504, 2517, 2625, 2902, 2904, 3802] {
                assert!(!ApiStatus { code, http, ..Default::default() }.chat_state_can_refresh());
            }
        }
        for http in [400, 401, 403, 429, 500, 503] {
            assert!(!ApiStatus { code: 2634, http, ..Default::default() }.chat_state_can_refresh());
        }
    }
}
