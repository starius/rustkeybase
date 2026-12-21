//! Essential unsent work, encrypted in the account vault independently of history caching.
//! Exploding plaintext is deliberately never admitted to this store by the GUI.

use crate::attachments::FileVersion;
use crate::vault::SecretString;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub conversations: BTreeMap<String, Conversation>,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverySnapshot").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Conversation {
    pub label: SecretString,
    pub draft: Draft,
    pub stash: Option<Draft>,
    pub edits: Vec<Edit>,
    pub outgoing: Vec<Outgoing>,
    pub attachment: Option<Attachment>,
    pub uploads: Vec<Upload>,
    pub cleared_exploding_work: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Draft {
    pub text: SecretString,
    pub compose: Option<Compose>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Compose { Reply(u64), Edit(u64) }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edit { pub target: u64, pub text: SecretString }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outgoing {
    pub id: [u8; 16],
    pub text: SecretString,
    pub reply_to: Option<u64>,
    pub rejected: bool,
    pub reply_unavailable: bool,
    /// Only a content-free, non-retryable delivery status is restored.
    pub cleared: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    #[serde(with = "file_list")]
    pub files: Vec<(PathBuf, SecretString)>,
    pub index: usize,
    pub path: SecretString,
    #[serde(with = "versions")]
    pub versions: BTreeMap<PathBuf, FileVersion>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    pub id: [u8; 16],
    #[serde(with = "path")]
    pub path: PathBuf,
    pub title: SecretString,
    pub version: Option<FileVersion>,
}

fn encode_path(value: &std::path::Path) -> String {
    #[cfg(unix)] {
        use std::os::unix::ffi::OsStrExt;
        format!("unix:{}", hex::encode(value.as_os_str().as_bytes()))
    }
    #[cfg(windows)] {
        use std::os::windows::ffi::OsStrExt;
        format!("windows:{}", hex::encode(value.as_os_str().encode_wide().flat_map(u16::to_le_bytes).collect::<Vec<_>>()))
    }
    #[cfg(not(any(unix, windows)))] { format!("text:{}", hex::encode(value.to_string_lossy().as_bytes())) }
}

fn decode_path(value: &str) -> std::result::Result<PathBuf, String> {
    #[cfg(unix)] {
        use std::os::unix::ffi::OsStringExt;
        let bytes = hex::decode(value.strip_prefix("unix:").ok_or("unsupported saved path platform")?).map_err(|_| "invalid saved path")?;
        Ok(std::ffi::OsString::from_vec(bytes).into())
    }
    #[cfg(windows)] {
        use std::os::windows::ffi::OsStringExt;
        let bytes = hex::decode(value.strip_prefix("windows:").ok_or("unsupported saved path platform")?).map_err(|_| "invalid saved path")?;
        if bytes.len() % 2 != 0 { return Err("invalid saved path".into()); }
        Ok(std::ffi::OsString::from_wide(&bytes.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>()).into())
    }
    #[cfg(not(any(unix, windows)))] {
        let bytes = hex::decode(value.strip_prefix("text:").ok_or("unsupported saved path platform")?).map_err(|_| "invalid saved path")?;
        Ok(String::from_utf8(bytes).map_err(|_| "invalid saved path")?.into())
    }
}

mod path {
    use super::*;
    pub fn serialize<S: serde::Serializer>(value: &std::path::Path, serializer: S) -> std::result::Result<S::Ok, S::Error> { encode_path(value).serialize(serializer) }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<PathBuf, D::Error> {
        decode_path(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}
mod file_list {
    use super::*;
    pub fn serialize<S: serde::Serializer>(value: &[(PathBuf, SecretString)], serializer: S) -> std::result::Result<S::Ok, S::Error> {
        value.iter().map(|(p, t)| (encode_path(p), t)).collect::<Vec<_>>().serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Vec<(PathBuf, SecretString)>, D::Error> {
        Vec::<(String, SecretString)>::deserialize(deserializer)?.into_iter().map(|(p, t)| Ok((decode_path(&p).map_err(serde::de::Error::custom)?, t))).collect()
    }
}
mod versions {
    use super::*;
    pub fn serialize<S: serde::Serializer>(value: &BTreeMap<PathBuf, FileVersion>, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        value.iter().map(|(p, v)| (encode_path(p), *v)).collect::<BTreeMap<_, _>>().serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<BTreeMap<PathBuf, FileVersion>, D::Error> {
        BTreeMap::<String, FileVersion>::deserialize(deserializer)?.into_iter().map(|(p, v)| Ok((decode_path(&p).map_err(serde::de::Error::custom)?, v))).collect()
    }
}

/// Bound to the exact account/device of this vault, not merely its display username.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stored {
    pub uid: String,
    pub device_id: String,
    pub snapshot: Snapshot,
}
