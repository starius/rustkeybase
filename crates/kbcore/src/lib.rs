//! Core library of rustkeybase: crypto, Keybase API client, sigchain verification and local vault.

pub mod api;
pub mod attachments;
pub mod avatars;
pub mod audit;
pub mod bots;
pub mod channels;
pub mod chat;
pub mod client;
pub mod conn;
pub mod crypto;
pub mod devices;
pub mod dns;
pub mod ephemeral;
pub mod error;
pub mod identify;
pub mod impteam;
pub mod kex2;
pub mod log;
pub mod merkle;
pub mod msgcache;
pub mod msgpack;
pub mod passphrase;
pub mod pgp;
pub mod provision;
pub mod puk;
pub mod pvl;
pub mod qr;
pub mod rpc;
pub mod recovery;
pub mod scheduled;
pub mod search;
pub mod signup;
pub mod team;
pub mod teamops;
pub mod user;
pub mod vault;

#[cfg(test)]
mod test_http;

pub use error::{Error, Result};

/// Our client name: the `X-Keybase-Client` header and the `client.name` of links we sign.
pub const CLIENT_NAME: &str = "rustkeybase";

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Identify this independent client consistently to the service and proof websites.
pub(crate) fn user_agent() -> String {
    format!("{CLIENT_NAME}/{} ({})", version(), std::env::consts::OS)
}
