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
    #[error("login: {0}")]
    Login(String),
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

/// The `status` object of a Keybase API reply.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct ApiStatus {
    pub code: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub desc: String,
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
