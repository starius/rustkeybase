use std::fmt;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("decode: {0}")]
    Decode(String),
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
    #[error("identify: {0}")]
    Identify(String),
    #[error("device: {0}")]
    Device(String),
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
    /// What kind of error this is, safe to log at any level: no usernames, server texts,
    /// paths or URLs.
    pub fn kind(&self) -> String {
        match self {
            Error::Crypto(_) => "crypto".into(),
            Error::Decode(_) => "decode".into(),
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
            Error::Identify(_) => "identify".into(),
            Error::Device(_) => "device".into(),
            Error::Api { endpoint, status } => format!(
                "api {}: status {} {} (http {})",
                api_path(endpoint),
                status.code,
                status.name,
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
                format!("http {}: {class}", api_path(endpoint))
            }
            Error::Io(e) => format!("io: {:?}", e.kind()),
        }
    }

    /// The full error for debug logs: may name users and teams, but never contains URLs
    /// (signed S3 URLs carry credentials).
    pub fn detail(&self) -> String {
        match self {
            Error::Http { source, .. } => {
                let mut s = self.kind();
                let mut src = std::error::Error::source(source);
                while let Some(e) = src {
                    s.push_str(&format!(": {e}"));
                    src = e.source();
                }
                s
            }
            Error::Api { endpoint, status } => format!("api {}: {status}", api_path(endpoint)),
            e => e.to_string(),
        }
    }
}

/// An endpoint name without any query string or host (those can carry identifiers).
fn api_path(endpoint: &str) -> &str {
    let e = endpoint.split(['?', '#']).next().unwrap_or_default();
    match e.find("://") {
        Some(i) => e[i + 3..].find('/').map_or("", |j| &e[i + 3 + j..]),
        None => e,
    }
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
        assert_eq!(api_path("https://s3.example/bucket/key?X-Amz-Signature=s"), "/bucket/key");
        assert_eq!(api_path("user/lookup?username=alice"), "user/lookup");
        assert_eq!(Error::Team("alice is not a member".into()).kind(), "team");
        let e = Error::Api {
            endpoint: "user/lookup".into(),
            status: ApiStatus { code: 205, name: "NOT_FOUND".into(), desc: "alice".into(), http: 200 },
        };
        assert_eq!(e.kind(), "api user/lookup: status 205 NOT_FOUND (http 200)");
        let e = Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "/home/x/secret.txt"));
        assert_eq!(e.kind(), "io: NotFound");
    }
}
