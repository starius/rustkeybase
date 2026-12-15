//! Core library of rustkeybase: crypto, Keybase API client, sigchain verification and local vault.

pub mod api;
pub mod chat;
pub mod client;
pub mod conn;
pub mod crypto;
pub mod error;
pub mod merkle;
pub mod msgpack;
pub mod provision;
pub mod puk;
pub mod rpc;
pub mod team;
pub mod user;
pub mod vault;

pub use error::{Error, Result};

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
