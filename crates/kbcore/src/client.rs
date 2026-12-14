//! Façade used by the GUI and `kbcli`.

use crate::api::{Api, Auth, SC_OK, Session};
use crate::crypto::{PaperKeys, derive_paper_keys};
use crate::error::{Error, Result};
use crate::puk::{self, PukRing};
use crate::user::{self, User, UserRef};
use std::sync::Arc;

/// A logged-in paper-key device.
pub struct LoggedIn {
    /// Authenticated API handle (NIST signed by the paper key).
    pub api: Api,
    pub user: User,
    pub device_id: String,
    pub device_name: String,
    pub paper: PaperKeys,
    pub puks: PukRing,
}

/// Operate as the user's paper-key device, following `engine/login_oneshot.go`: derive the paper keys,
/// load and verify the user, find the paper device by its signing KID (a live sibkey of a `backup` device
/// whose live encryption subkey is the paper DH key), check the session with `sesscheck`, then fetch and
/// verify the per-user keys. Nothing is posted to the sigchain.
pub async fn login_paper_key(username: &str, phrase: &str) -> Result<LoggedIn> {
    let phrase = zeroize::Zeroizing::new(phrase.to_string());
    let paper = tokio::task::spawn_blocking(move || derive_paper_keys(&phrase))
        .await
        .map_err(|e| Error::Login(format!("key derivation task: {e}")))??;
    let api = Api::new()?;
    let user = user::load_user(&api, UserRef::Name(username), None).await?;

    let sig_kid = paper.sig.kid();
    let enc_kid = paper.dh.kid();
    let device = user
        .device_of(&sig_kid)
        .ok_or_else(|| Error::Login("this paper key is not a device of this user".into()))?;
    if !user.is_active_sibkey(&sig_kid) {
        return Err(Error::Login("this paper key has been revoked".into()));
    }
    if device.typ != "backup" {
        return Err(Error::Login(format!(
            "key belongs to a {:?} device, not a paper key",
            device.typ
        )));
    }
    if !user.is_active_subkey(&enc_kid) || user.kid_to_device.get(&enc_kid) != Some(&device.id) {
        return Err(Error::Login(
            "paper key encryption key is not a live subkey of the paper device".into(),
        ));
    }
    let (device_id, device_name) = (device.id.clone(), device.name.clone());

    let session = Session::new(&user.uid, &device_id, paper.sig.clone())?;
    let api = api.with_session(Arc::new(session));
    api.get_json("sesscheck", &[], Auth::Required, &[SC_OK])
        .await?;

    let puks = puk::fetch(&api, &user, &device_id, &paper.dh).await?;
    Ok(LoggedIn {
        api,
        user,
        device_id,
        device_name,
        paper,
        puks,
    })
}
