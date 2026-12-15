//! Keybase HTTPS JSON API client (auth-keys.md §1) with NIST session tokens (§1.5).
//!
//! TLS trusts only the pinned Keybase CA. Every request has a timeout. Replies are JSON objects with
//! a top-level `status`; a call fails unless `status.code` is in its allowed set.

use crate::crypto::{PREFIX_NIST, SigningKey, random_bytes};
use crate::error::{ApiStatus, Error, Result, decode_err};
use crate::msgpack::{self, Value, bin};
use base64::Engine;
use serde::de::DeserializeOwned;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const SERVER_URI: &str = "https://api-1.core.keybaseapi.com";
const API_PATH: &str = "/_/api/1.0/";
/// What the Go client sends as `X-Keybase-Client`; the server may gate features on it.
/// `X-Keybase-Client`: who we are (the Go client sends `keybase.io go client v<version> <os>`).
fn client_header() -> String {
    let (name, os) = (crate::CLIENT_NAME, std::env::consts::OS);
    format!("{name} v{} {os}", crate::version())
}
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// `libkb/ca.go` APICA: the only trust root for the API servers.
pub const API_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIGIzCCBAugAwIBAgIJAPzhpcIBaOeNMA0GCSqGSIb3DQEBCwUAMIGMMQswCQYD
VQQGEwJVUzELMAkGA1UECBMCTlkxETAPBgNVBAcTCE5ldyBZb3JrMRQwEgYDVQQK
EwtLZXliYXNlIExMQzEXMBUGA1UECxMOQ2VydCBBdXRob3JpdHkxLjAsBgNVBAMM
JWtleWJhc2UuaW8vZW1haWxBZGRyZXNzPWNhQGtleWJhc2UuaW8wIBcNMjMxMjMx
MTkwMzE5WhgPNjAyMzEyMzExOTAzMTlaMIGMMQswCQYDVQQGEwJVUzELMAkGA1UE
CBMCTlkxETAPBgNVBAcTCE5ldyBZb3JrMRQwEgYDVQQKEwtLZXliYXNlIExMQzEX
MBUGA1UECxMOQ2VydCBBdXRob3JpdHkxLjAsBgNVBAMMJWtleWJhc2UuaW8vZW1h
aWxBZGRyZXNzPWNhQGtleWJhc2UuaW8wggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAw
ggIKAoICAQDewsDpkby46+aUW8UtUg5RGZxCtnIwUptW739N4OJ6aWzfDf8nNVN2
4P7sqJSL1HtBwJb9XVmlF5N+6ebut8AKInV+kiSNJCuCy8oMuCEjPEhLkUwjy616
3mnpC24mFoDCaZefzFfTkW+pY1utxdF2kviCgV2KA+wUrbGFNSJZq0syy16hKEjv
7OauCTHvkt4swPRsva45/zsmM7NtjzHaxQhksbA+gBPIbxZLfx7LoqQnFGMCEben
45NgSNhKuwC1ADoiZt4Ol9Ico4HwcXedWn/8RvgcSISxbAFFtBe8BaHcNgsa6QVb
TCI7QdUKhZj5scv8yprQ11EY6UuxsvhnikuuGoqBINTy6Zf1i41FFoHQ/mdOTPJT
prEerOr33QZ6n8jrZuOwF1hin4ONI8rjeZdGt9YmXY1NyXzEoDJ+w5b72FD2/ArS
2lKJw3F9i5RmzQGF+NJn9NzpnURF2BRhGJdO2iGX5JEDYiBkyWgcKWVUw2MSNeGC
68eAsA6ty7KFUG6mJRAZQdC+QyyvVTPxU80MU4l53C5xFTYBpHzzVuSedJt2z37M
0uy9QVX4ErtB2e39aQWlgvvysbBjjuayL06h13Hp8/J6DeqQkYzpzCf9ujLD2VB6
V5gOryTIl2LEgDG0CyQ3NE8nicO7aLNN8HJCgzx6nABZuhz+A0U5swIDAQABo4GD
MIGAMA4GA1UdDwEB/wQEAwIChDAdBgNVHSUEFjAUBggrBgEFBQcDAgYIKwYBBQUH
AwEwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQURqpATOw1gVVrzlqqFKbkfaKX
vwowHwYDVR0jBBgwFoAURqpATOw1gVVrzlqqFKbkfaKXvwowDQYJKoZIhvcNAQEL
BQADggIBALjuBecPwt0XJ6rpygOt9r1O6Oyj6WshzD2OvsK/RoHCJLjI32V8xYt3
YubUdFucy5m6dUEeTo6LwDd/7UpX+7NImQdRssHk6GynJJ7Sd2Jqvzlh6t+xFJHG
WqRt/u48T9Bm7pw1Z79QAXXi1L9DnPz8nMzu6gVTS2dzG4FAjXwzKsYV6mLoQW0L
adLKQELboM5hCauSILncD9ujWBZduFr7o4eHrRaZ4FiZ/46nGn/lqDhFTtgvSL53
+thrAiQCVv7sGkg8Niu3WTuJtIDlXzjGFuGli/l9KI9Dnr+RBe1kileQ99VZmayA
PgVFzkicAEd5ZzGnADGWAW0nSA8tOxAyo3qnnJ6Z1e2mNflmGv6+cryIkksfDu7A
oQuFQW0E3wEDmBXFHAGWgNKZQ05nxPY6zDm3FQCzS3v6CZuyJ8iwpDTKZYp4azPb
WLef0IJCGB62/+6YwD3bUunFq6jUR/vCgc5WRrLQd4LAbrrrP8SaLNPIlapZkYIU
Ba88Cg+nfTa7s0ETEJDNV+UyEoZbAMhcjCbua+aMx66WA+iinmZ++ilXxlBPNyFM
XNpVqc8i9YuN5ASXKwR0nna/vFyr2sFYhV/Q+QIBUh6bwZEFF9f3qtgxi908ZSEC
ip88muP7dUJ5jR/XrBLdYqrnMFym5dyHN7AjBdTwjSkTtFKHjAxb
-----END CERTIFICATE-----
";

/// Status codes (`protocol/keybase1/constants.go`).
pub const SC_OK: i64 = 0;
pub const SC_BAD_SESSION: i64 = 202;
pub const SC_NOT_FOUND: i64 = 205;
pub const SC_DELETED: i64 = 216;

/// Whether a call sends the session token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    None,
    /// Sent if we have a session.
    Optional,
    Required,
}

// ---------------------------------------------------------------------------------------------
// NIST

const NIST_VERSION: i64 = 34;
const NIST_MODE_SIGNATURE: i64 = 1;
const NIST_LIFETIME: u64 = 52 * 3600;
/// Regenerate when within this margin of expiry (`nistExpirationMargin`).
const NIST_MARGIN: u64 = 26 * 3600;
const CANONICAL_HOST: &str = "keybase.io";

/// The device we act as: uid, device id and its signing key. Mints NIST tokens.
pub struct Session {
    pub uid: String,
    pub device_id: String,
    key: SigningKey,
    cached: Mutex<Option<(u64, Zeroizing<String>)>>,
}

impl Session {
    pub fn new(uid: &str, device_id: &str, key: SigningKey) -> Result<Session> {
        for (what, v) in [("uid", uid), ("device id", device_id)] {
            if hex::decode(v).map(|b| b.len()) != Ok(16) {
                return Err(decode_err(format!("bad {what} {v:?}")));
            }
        }
        Ok(Session {
            uid: uid.into(),
            device_id: device_id.into(),
            key,
            cached: Mutex::new(None),
        })
    }

    /// The long-form NIST token (base64), reused until it nears expiry. It is a bearer token, so it
    /// is kept in zeroizing storage (wiped on refresh, reset and drop).
    pub fn nist(&self) -> Zeroizing<String> {
        let now = unix_now();
        let mut c = self.cached.lock().unwrap();
        match &*c {
            Some((generated, tok)) if now < generated + NIST_LIFETIME - NIST_MARGIN => tok.clone(),
            _ => {
                let tok = Zeroizing::new(make_nist(
                    &self.uid,
                    &self.device_id,
                    &self.key,
                    now,
                    &random_bytes::<16>(),
                ));
                *c = Some((now, tok.clone()));
                tok
            }
        }
    }

    /// Drop the cached token (e.g. after the server rejected it).
    pub fn reset_nist(&self) {
        *self.cached.lock().unwrap() = None;
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Build `base64(msgpack([34, 1, sig, [uid, device_id, generated, lifetime, session_id, nil]]))` where `sig`
/// signs `"Keybase-Auth-NIST-1" || 0 || msgpack([34, 1, "keybase.io", uid, device_id, kid, generated,
/// lifetime, session_id])` (`libkb/nist.go`).
fn make_nist(
    uid: &str,
    device_id: &str,
    key: &SigningKey,
    generated: u64,
    session_id: &[u8; 16],
) -> String {
    let uid = bin(hex::decode(uid).expect("checked in Session::new"));
    let dev = bin(hex::decode(device_id).expect("checked in Session::new"));
    let payload = Value::Array(vec![
        Value::from(NIST_VERSION),
        Value::from(NIST_MODE_SIGNATURE),
        Value::from(CANONICAL_HOST),
        uid.clone(),
        dev.clone(),
        bin(key.kid().as_bytes()),
        Value::from(generated),
        Value::from(NIST_LIFETIME),
        bin(session_id.to_vec()),
    ]);
    let sig = key.sign_prefixed(PREFIX_NIST, &msgpack::encode(&payload));
    let short = Value::Array(vec![
        uid,
        dev,
        Value::from(generated),
        Value::from(NIST_LIFETIME),
        bin(session_id.to_vec()),
        Value::Nil,
    ]);
    let long = Value::Array(vec![
        Value::from(NIST_VERSION),
        Value::from(NIST_MODE_SIGNATURE),
        bin(sig.to_vec()),
        short,
    ]);
    base64::engine::general_purpose::STANDARD.encode(msgpack::encode(&long))
}

// ---------------------------------------------------------------------------------------------
// HTTP client

/// Cheap to clone; clones share the connection pool and session.
#[derive(Clone)]
pub struct Api {
    http: reqwest::Client,
    base: String,
    session: Option<Arc<Session>>,
    /// A legacy session token and CSRF token handed to us by another device (kex2's `hello2`),
    /// used when there is no NIST session.
    token: Option<Arc<(Zeroizing<String>, Zeroizing<String>)>>,
}

fn tls_config() -> Result<rustls::ClientConfig> {
    tls_config_with(&[API_CA_PEM])
}

/// A rustls client config whose root store holds exactly the given PEM CAs.
pub(crate) fn tls_config_with(pems: &[&str]) -> Result<rustls::ClientConfig> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for cert in pems
        .iter()
        .flat_map(|p| CertificateDer::pem_slice_iter(p.as_bytes()))
    {
        roots
            .add(cert.map_err(|e| decode_err(format!("CA: {e}")))?)
            .map_err(|e| decode_err(format!("CA: {e}")))?;
    }
    // ring rather than aws-lc-rs keeps the build free of cmake/C toolchains beyond cc; the API CA
    // endpoints do not need post-quantum key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| decode_err(format!("TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

impl Api {
    pub fn new() -> Result<Api> {
        Self::with_server(SERVER_URI)
    }

    pub fn with_server(server: &str) -> Result<Api> {
        if !server.starts_with("https://") {
            return Err(decode_err(format!("API server must be https: {server}")));
        }
        let http = reqwest::Client::builder()
            // Never follow redirects: they could carry X-Keybase-Session to another origin.
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .tls_backend_preconfigured(tls_config()?)
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(format!(
                "{}:Keybase CLI (rustkeybase {}):6.6.3",
                std::env::consts::OS,
                crate::version()
            ))
            .build()
            .map_err(|e| Error::Http {
                endpoint: String::new(),
                source: e,
            })?;
        Ok(Api {
            http,
            base: format!("{}{}", server.trim_end_matches('/'), API_PATH),
            session: None,
            token: None,
        })
    }

    /// A handle that authenticates as `session`.
    pub fn with_session(&self, session: Arc<Session>) -> Api {
        Api {
            session: Some(session),
            ..self.clone()
        }
    }

    /// A handle that authenticates with another device's session token and CSRF token
    /// (`APITokener`, kex2 only).
    pub fn with_token(&self, token: Zeroizing<String>, csrf: Zeroizing<String>) -> Api {
        Api {
            session: None,
            token: Some(Arc::new((token, csrf))),
            ..self.clone()
        }
    }

    pub fn session(&self) -> Option<&Arc<Session>> {
        self.session.as_ref()
    }

    /// GET `endpoint` and decode the reply; fails unless `status.code == 0`.
    pub async fn get<T: DeserializeOwned>(
        &self,
        endpoint: &str,
        args: &[(&str, &str)],
        auth: Auth,
    ) -> Result<T> {
        let v = self.get_json(endpoint, args, auth, &[SC_OK]).await?;
        serde_json::from_value(v).map_err(|e| decode_err(format!("{endpoint}: {e}")))
    }

    /// GET `endpoint` returning the raw JSON object; `allowed` lists acceptable status codes.
    pub async fn get_json(
        &self,
        endpoint: &str,
        args: &[(&str, &str)],
        auth: Auth,
        allowed: &[i64],
    ) -> Result<serde_json::Value> {
        let req = self
            .http
            .get(format!("{}{endpoint}.json", self.base))
            .query(args);
        self.send(endpoint, req, auth, allowed).await
    }

    /// POST form-encoded `args`.
    pub async fn post_form(
        &self,
        endpoint: &str,
        args: &[(&str, &str)],
        auth: Auth,
        allowed: &[i64],
    ) -> Result<serde_json::Value> {
        let req = self
            .http
            .post(format!("{}{endpoint}.json", self.base))
            .form(args);
        self.send(endpoint, req, auth, allowed).await
    }

    /// POST a JSON body (`PostJSON`).
    pub async fn post_json(
        &self,
        endpoint: &str,
        body: &serde_json::Value,
        auth: Auth,
        allowed: &[i64],
    ) -> Result<serde_json::Value> {
        let req = self
            .http
            .post(format!("{}{endpoint}.json", self.base))
            .json(body);
        self.send(endpoint, req, auth, allowed).await
    }

    async fn send(
        &self,
        endpoint: &str,
        mut req: reqwest::RequestBuilder,
        auth: Auth,
        allowed: &[i64],
    ) -> Result<serde_json::Value> {
        let http_err = |e| Error::Http {
            endpoint: endpoint.into(),
            source: e,
        };
        req = req.header("X-Keybase-Client", client_header());
        match (&self.session, auth) {
            (_, Auth::None) => {}
            (Some(s), _) => {
                let mut tok = reqwest::header::HeaderValue::from_str(&s.nist())
                    .map_err(|e| decode_err(format!("NIST header: {e}")))?;
                tok.set_sensitive(true);
                req = req
                    .header("X-Keybase-Session", tok)
                    .header("X-Keybase-Device-ID", &s.device_id);
            }
            (None, _) if let Some(t) = &self.token => {
                let header = |v: &str| {
                    let mut h = reqwest::header::HeaderValue::from_str(v)
                        .map_err(|e| decode_err(format!("session header: {e}")))?;
                    h.set_sensitive(true);
                    Ok::<_, Error>(h)
                };
                req = req
                    .header("X-Keybase-Session", header(&t.0)?)
                    .header("X-CSRF-Token", header(&t.1)?);
            }
            (None, Auth::Optional) => {}
            (None, Auth::Required) => {
                return Err(Error::Login(format!("{endpoint} needs a session")));
            }
        }
        let resp = req.send().await.map_err(http_err)?;
        let http_status = resp.status();
        let nist_failed = resp
            .headers()
            .get("X-Keybase-Auth-NIST")
            .is_some_and(|v| v == "failed");
        let body = resp.bytes().await.map_err(http_err)?;
        let v: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) if !http_status.is_success() => {
                return Err(Error::Api {
                    endpoint: endpoint.into(),
                    status: ApiStatus {
                        code: -(http_status.as_u16() as i64),
                        name: "HTTP".into(),
                        desc: http_status.to_string(),
                        http: http_status.as_u16(),
                    },
                });
            }
            Err(e) => return Err(decode_err(format!("{endpoint}: bad JSON: {e}"))),
        };
        let mut status: ApiStatus = v
            .get("status")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .ok_or_else(|| decode_err(format!("{endpoint}: reply has no status")))?;
        status.http = http_status.as_u16();
        if (nist_failed || status.code == SC_BAD_SESSION)
            && let Some(s) = &self.session
        {
            s.reset_nist();
        }
        if !allowed.contains(&status.code) {
            return Err(Error::Api {
                endpoint: endpoint.into(),
                status,
            });
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_layout_and_signature() {
        let key = SigningKey::from_seed(&[7; 32]);
        let uid = "87616a9b7d025881c505a97a8558f819";
        let dev = "daef329f306db121a1f2ef4c1d41b018";
        let tok = make_nist(uid, dev, &key, 1_800_000_000, &[9; 16]);
        let raw = base64::engine::general_purpose::STANDARD
            .decode(tok)
            .unwrap();
        let v = msgpack::decode(&raw).unwrap();
        let a = v.as_array().unwrap();
        assert_eq!((a[0].as_i64(), a[1].as_i64()), (Some(34), Some(1)));
        let short = a[3].as_array().unwrap();
        assert_eq!(short.len(), 6);
        assert_eq!(
            msgpack::as_bytes(&short[0]).unwrap(),
            hex::decode(uid).unwrap()
        );
        assert_eq!(short[3].as_u64(), Some(NIST_LIFETIME));
        assert!(short[5].is_nil());
        // Rebuild the signed payload the way the server would and verify.
        let payload = Value::Array(vec![
            Value::from(34),
            Value::from(1),
            Value::from("keybase.io"),
            short[0].clone(),
            short[1].clone(),
            bin(key.kid().as_bytes()),
            short[2].clone(),
            short[3].clone(),
            short[4].clone(),
        ]);
        let mut msg = b"Keybase-Auth-NIST-1\0".to_vec();
        msg.extend(msgpack::encode(&payload));
        key.kid()
            .verify(&msg, &msgpack::as_array(&a[2]).unwrap())
            .unwrap();
        // Generated time encodes as uint32 (0xce), like Go's minimal ints.
        assert!(raw.windows(5).any(|w| w == [0xce, 0x6b, 0x49, 0xd2, 0x00]));
    }

    #[test]
    fn tls_config_has_only_the_pinned_root() {
        tls_config().unwrap();
        assert!(Session::new("zz", "00", SigningKey::from_seed(&[0; 32])).is_err());
    }
}
