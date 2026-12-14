//! Core library of rustkeybase: crypto, Keybase API client, sigchain verification and local vault.

pub mod crypto;
pub mod error;
pub mod msgpack;
pub mod vault;

pub use error::{Error, Result};

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
