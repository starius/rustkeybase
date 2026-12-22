//! Profile pictures of users and teams, as the official client shows them (Go's
//! `avatars.SimpleSource`): the API names each picture's URL (`image/username_pic_lookups`,
//! `image/team_avatar_lookups`, format `square_192`), and the picture is fetched from Keybase's
//! image store on S3.
//!
//! Only `https://s3.amazonaws.com/keybase_processed_uploads/<file>` is ever fetched: anything
//! else the API might name is ignored. Fetches use Mozilla's roots (S3 has a public
//! certificate), follow no redirects, use no proxy, reach only public addresses, send no
//! credentials or cookies, and read at most [`MAX_BYTES`]. Pictures are decoded by the
//! restricted decoder of [`crate::attachments`] (PNG, JPEG and WebP only, bounded dimensions
//! and memory) and scaled down to [`SIDE`] pixels. Nothing is written to disk.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::api::{Api, Auth};
use crate::error::{Error, Result, decode_err};

/// The format asked for (192x192; shown at up to 96 logical pixels).
pub const FORMAT: &str = "square_192";
/// Names per lookup request.
pub const MAX_BATCH: usize = 50;
/// The largest picture read.
pub const MAX_BYTES: usize = 1 << 20;
/// Pictures are scaled down to this side (pixels).
pub const SIDE: u32 = 96;
const TIMEOUT: Duration = Duration::from_secs(20);
const HOST: &str = "s3.amazonaws.com";
const PREFIX: &str = "/keybase_processed_uploads/";

#[derive(serde::Deserialize)]
struct Lookup {
    /// Go decodes a `null` entry as an empty map.
    pictures: Vec<Option<HashMap<String, Option<String>>>>,
}

/// Whether `name` can be asked for: a username, or a (sub)team name if `teams`. The request
/// joins names with commas, so a chat name such as `alice,bob` would ask for more pictures
/// than names and fail the whole batch.
fn askable(teams: bool, name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || (teams && b == b'.'))
}

/// The picture URLs of `names` (users, or teams if `teams`), in order; `None` for those without
/// a picture (or with a URL outside Keybase's image store), and for what is not a user or
/// team name (not asked for).
pub async fn lookup(api: &Api, teams: bool, names: &[String]) -> Result<Vec<Option<String>>> {
    let (endpoint, param) = if teams {
        ("image/team_avatar_lookups", "team_names")
    } else {
        ("image/username_pic_lookups", "usernames")
    };
    let asked: Vec<&str> = names.iter().map(String::as_str).filter(|n| askable(teams, n)).collect();
    if asked.is_empty() {
        return Ok(vec![None; names.len()]);
    }
    let joined = asked.join(",");
    let res: Lookup = api
        .get(
            endpoint,
            &[(param, joined.as_str()), ("formats", FORMAT)],
            Auth::Optional,
        )
        .await?;
    if res.pictures.len() != asked.len() {
        return Err(decode_err(format!("{endpoint}: wrong number of pictures")));
    }
    let mut urls = res
        .pictures
        .into_iter()
        .map(|m| m.and_then(|mut m| m.remove(FORMAT).flatten()).filter(|u| allowed(u)));
    Ok(names
        .iter()
        .map(|n| if askable(teams, n) { urls.next().flatten() } else { None })
        .collect())
}

/// Whether `url` is a picture in Keybase's image store: https, `s3.amazonaws.com` on the
/// default port, no userinfo, query or fragment, one plain file name under
/// `/keybase_processed_uploads/`.
pub fn allowed(url: &str) -> bool {
    let Ok(u) = url::Url::parse(url) else {
        return false;
    };
    let file = u.path().strip_prefix(PREFIX).unwrap_or_default();
    u.scheme() == "https"
        && matches!(u.host(), Some(url::Host::Domain(h)) if h == HOST)
        && u.port().is_none()
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
        && !file.is_empty()
        && file.len() <= 128
        && !file.starts_with('.')
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn client() -> Result<&'static reqwest::Client> {
    static C: OnceLock<std::result::Result<reqwest::Client, String>> = OnceLock::new();
    C.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .dns_resolver(Arc::new(crate::identify::PublicOnly))
            .no_proxy()
            .tls_backend_preconfigured(tls)
            .timeout(TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("http client: {e}"))
    })
    .as_ref()
    .map_err(decode_err)
}

/// Download the picture at `url` (which must pass [`allowed`]).
pub async fn fetch(url: &str) -> Result<Vec<u8>> {
    if !allowed(url) {
        return Err(decode_err("avatar: refused URL"));
    }
    let http = |e| Error::Http {
        endpoint: "avatar GET".into(),
        source: e,
    };
    let mut resp = client()?.get(url).send().await.map_err(http)?;
    if resp.status().as_u16() != 200 {
        return Err(decode_err(format!(
            "avatar: http {}",
            resp.status().as_u16()
        )));
    }
    if resp.content_length().is_some_and(|n| n > MAX_BYTES as u64) {
        return Err(decode_err("avatar: too large"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(http)? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BYTES {
            return Err(decode_err("avatar: too large"));
        }
    }
    Ok(body)
}

/// Pictures downloaded (and held until decoded) at a time, across all batches.
pub const MAX_FETCHES: usize = 4;
static FETCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_FETCHES);

/// Fetch and decode the picture at `url`: RGBA pixels at most [`SIDE`] square. At most
/// [`MAX_FETCHES`] run at a time in the whole process, so neither connections nor buffered
/// pictures grow with the number of batches.
pub async fn load(url: &str) -> Result<(u32, u32, Vec<u8>)> {
    let _permit = FETCHES
        .acquire()
        .await
        .map_err(|_| decode_err("avatar: closed"))?;
    let data = fetch(url).await?;
    crate::attachments::decode_avatar(data).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn chat_names_are_not_asked_for_and_cannot_fail_the_batch() {
        let url = format!("https://{HOST}{PREFIX}abc_square_192.jpg");
        // The server answers one entry per name it was sent; Go accepts a null entry.
        let (api, server) = crate::test_http::serve(vec![serde_json::json!({
            "status": {"code": 0, "name": "OK"},
            "pictures": [{FORMAT: url}, null, {FORMAT: null}],
        })])
        .await;
        let names: Vec<String> = ["alice", "me,bob", "carol", "bob@twitter", "dave", ""]
            .map(String::from)
            .into();
        let urls = lookup(&api, false, &names).await.unwrap();
        assert_eq!(urls, [Some(url), None, None, None, None, None]);
        let request = server.await.unwrap().remove(0);
        assert!(request.target.contains("usernames=alice%2Ccarol%2Cdave&"), "{}", request.target);
        // Nothing to ask for: no request.
        let (api, server) = crate::test_http::serve(vec![]).await;
        let names = ["a,b".to_string(), "team.sub".to_string()];
        assert_eq!(lookup(&api, false, &names).await.unwrap(), [None, None]);
        assert!(server.await.unwrap().is_empty());
        assert!(askable(true, "team.sub") && !askable(false, "team.sub"));
    }

    #[test]
    fn only_keybase_image_store() {
        assert!(allowed(
            "https://s3.amazonaws.com/keybase_processed_uploads/4c7cff041ee54c71fd25595898133505_192_192.jpg"
        ));
        for u in [
            "http://s3.amazonaws.com/keybase_processed_uploads/a.jpg",
            "https://s3.amazonaws.com:8443/keybase_processed_uploads/a.jpg",
            "https://evil.s3.amazonaws.com/keybase_processed_uploads/a.jpg",
            "https://s3.amazonaws.com.evil.com/keybase_processed_uploads/a.jpg",
            "https://user@s3.amazonaws.com/keybase_processed_uploads/a.jpg",
            "https://s3.amazonaws.com/other_bucket/a.jpg",
            "https://s3.amazonaws.com/keybase_processed_uploads/",
            "https://s3.amazonaws.com/keybase_processed_uploads/a/b.jpg",
            "https://s3.amazonaws.com/keybase_processed_uploads/../x.jpg",
            "https://s3.amazonaws.com/keybase_processed_uploads/a.jpg?x=1",
            "https://s3.amazonaws.com/keybase_processed_uploads/a.jpg#f",
            "https://127.0.0.1/keybase_processed_uploads/a.jpg",
            "file:///keybase_processed_uploads/a.jpg",
            "",
        ] {
            assert!(!allowed(u), "{u}");
        }
    }
}
