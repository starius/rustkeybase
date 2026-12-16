//! Keybase HTTPS JSON API client (auth-keys.md §1) with NIST session tokens (§1.5).
//!
//! TLS trusts only the pinned Keybase CA. Every request has a timeout. Replies are JSON objects with
//! a top-level `status`; a call fails unless `status.code` is in its allowed set.

use crate::crypto::{PREFIX_NIST, SigningKey, random_bytes};
use crate::error::{ApiStatus, Error, Result, decode_err};
use crate::msgpack::{self, Value, bin};
use base64::Engine;
use serde::de::DeserializeOwned;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::Instant;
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
/// Bound aggregate API work, including handles made for background tasks and new sessions.
const MAX_REQUESTS: usize = 8;
const THROTTLE_FALLBACK: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Default)]
enum Cooldown {
    #[default]
    None,
    Until(Instant),
    /// A valid Retry-After delay too large for the monotonic clock. Do not retry early.
    Indefinite,
}

struct RequestGate {
    slots: Semaphore,
    cooldown: Mutex<Cooldown>,
}

impl RequestGate {
    fn new() -> Self {
        Self {
            slots: Semaphore::new(MAX_REQUESTS),
            cooldown: Mutex::new(Cooldown::None),
        }
    }

    async fn acquire(&self) -> SemaphorePermit<'_> {
        let permit = self.slots.acquire().await.expect("API gate is never closed");
        loop {
            let cooldown = *self.cooldown.lock().unwrap();
            match cooldown {
                Cooldown::None => return permit,
                Cooldown::Until(at) if at <= Instant::now() => return permit,
                Cooldown::Until(at) => tokio::time::sleep_until(at).await,
                Cooldown::Indefinite => std::future::pending::<()>().await,
            }
            // A later refusal may have extended the cooldown while this call slept.
        }
    }

    fn defer_for(&self, delay: Duration) {
        let until = Instant::now().checked_add(delay);
        let mut current = self.cooldown.lock().unwrap();
        *current = match (*current, until) {
            (Cooldown::Indefinite, _) | (_, None) => Cooldown::Indefinite,
            (Cooldown::Until(old), Some(new)) => Cooldown::Until(old.max(new)),
            (Cooldown::None, Some(new)) => Cooldown::Until(new),
        };
    }
}

fn shared_gate() -> Arc<RequestGate> {
    static GATE: OnceLock<Arc<RequestGate>> = OnceLock::new();
    GATE.get_or_init(|| Arc::new(RequestGate::new())).clone()
}

/// RFC 9110 Retry-After: delay seconds or any of the three HTTP-date forms. Invalid or
/// missing values get a conservative default; enormous valid integers never overflow into
/// a short delay. RFC 850's two-digit year uses HTTP's rolling 50-year interpretation.
fn retry_after(value: Option<&str>, now: SystemTime) -> Duration {
    let Some(value) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return THROTTLE_FALLBACK;
    };
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return Duration::from_secs(value.parse().unwrap_or(u64::MAX));
    }
    for (format, short_year) in [
        ("%a, %d %b %Y %H:%M:%S GMT", false),
        ("%A, %d-%b-%y %H:%M:%S GMT", true),
        ("%a %b %e %H:%M:%S %Y", false),
    ] {
        let Ok(mut date) = jiff::fmt::strtime::BrokenDownTime::parse(format, value) else {
            continue;
        };
        if short_year {
            let Ok(timestamp) = jiff::Timestamp::try_from(now) else { continue };
            let now = timestamp.to_zoned(jiff::tz::TimeZone::UTC).datetime();
            let Ok(limit) = now.checked_add(jiff::Span::new().years(50)) else { continue };
            let Some(parsed) = date.year() else { continue };
            let mut year = limit.year().div_euclid(100) * 100 + parsed.rem_euclid(100);
            if year > limit.year() {
                year -= 100;
            }
            if date.set_year(Some(year)).is_err() {
                continue;
            }
            // Compare the full timestamp against the rolling limit, not just its year.
            // The weekday belongs to the final interpreted century, so validate it only
            // after choosing that century.
            let weekday = date.weekday();
            date.set_weekday(None);
            let Ok(candidate) = date.to_datetime() else { continue };
            if candidate > limit && date.set_year(Some(year - 100)).is_err() {
                continue;
            }
            date.set_weekday(weekday);
        }
        let Ok(date) = date.to_datetime() else { continue };
        let Ok(timestamp) = jiff::tz::Offset::UTC.to_timestamp(date) else { continue };
        let time: SystemTime = timestamp.into();
        return time.duration_since(now).unwrap_or_default();
    }
    THROTTLE_FALLBACK
}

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
    gate: Arc<RequestGate>,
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
    /// An isolated loopback transport for protocol tests; production constructors stay HTTPS-only.
    #[cfg(test)]
    pub(crate) fn for_test(base: String) -> Api {
        Api {
            http: reqwest::Client::builder()
                .no_proxy()
                .tls_backend_preconfigured(tls_config().unwrap())
                .timeout(REQUEST_TIMEOUT)
                .build()
                .unwrap(),
            base,
            gate: Arc::new(RequestGate::new()),
            session: None,
            token: Some(Arc::new((Zeroizing::new("mock-token".into()), Zeroizing::new("mock-csrf".into())))),
        }
    }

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
            .user_agent(crate::user_agent())
            .build()
            .map_err(|e| Error::Http {
                endpoint: String::new(),
                source: e,
            })?;
        Ok(Api {
            http,
            base: format!("{}{}", server.trim_end_matches('/'), API_PATH),
            gate: shared_gate(),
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
        // Waiting is cancellable and bounded separately from the request itself. New API
        // handles and sessions share this gate, so they cannot escape a server cooldown.
        let _slot = tokio::time::timeout(REQUEST_TIMEOUT, self.gate.acquire())
            .await
            .map_err(|_| Error::Api {
                endpoint: endpoint.into(),
                status: ApiStatus {
                    code: -1,
                    name: "CLIENT_TIMEOUT".into(),
                    desc: "Timed out waiting for an API request slot or rate-limit cooldown; retry later".into(),
                    http: 0,
                },
            })?;
        let resp = req.send().await.map_err(http_err)?;
        let http_status = resp.status();
        let retry = retry_after(
            resp.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()),
            SystemTime::now(),
        );
        if matches!(
            http_status,
            reqwest::StatusCode::TOO_MANY_REQUESTS | reqwest::StatusCode::SERVICE_UNAVAILABLE
        ) {
            // Apply this before reading or decoding the body, even if it is malformed.
            self.gate.defer_for(retry);
        }
        let nist_failed = resp
            .headers()
            .get("X-Keybase-Auth-NIST")
            .is_some_and(|v| v == "failed");
        let body = resp.bytes().await.map_err(http_err)?;
        let result = decode_response(endpoint, http_status, &body, allowed);
        let status_code = match &result {
            Err(Error::Api { status, .. }) => Some(status.code),
            Ok(v) => v["status"]["code"].as_i64(),
            _ => None,
        };
        if matches!(status_code, Some(210 | 602)) {
            // Keybase can also report application-level throttling over HTTP 200.
            self.gate.defer_for(retry);
        }
        if (nist_failed || status_code == Some(SC_BAD_SESSION))
            && let Some(s) = &self.session
        {
            s.reset_nist();
        }
        result
    }
}

/// A successful application status never overrides a failed HTTP envelope. Preserve a
/// meaningful application refusal where available, including its original HTTP status.
fn decode_response(
    endpoint: &str,
    http_status: reqwest::StatusCode,
    body: &[u8],
    allowed: &[i64],
) -> Result<serde_json::Value> {
    let parsed = serde_json::from_slice::<serde_json::Value>(body);
    if !http_status.is_success() {
        let mut status = parsed
            .as_ref()
            .ok()
            .and_then(|v| v.get("status"))
            .and_then(|v| serde_json::from_value::<ApiStatus>(v.clone()).ok())
            .filter(|s| s.code > 0)
            .unwrap_or_else(|| ApiStatus {
                code: -(http_status.as_u16() as i64),
                name: "HTTP".into(),
                desc: http_status.to_string(),
                http: http_status.as_u16(),
            });
        status.http = http_status.as_u16();
        return Err(Error::Api {
            endpoint: endpoint.into(),
            status,
        });
    }
    let v = parsed.map_err(|e| decode_err(format!("{endpoint}: bad JSON: {e}")))?;
    let mut status: ApiStatus = v
        .get("status")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .ok_or_else(|| decode_err(format!("{endpoint}: reply has no status")))?;
    status.http = http_status.as_u16();
    if !allowed.contains(&status.code) {
        return Err(Error::Api {
            endpoint: endpoint.into(),
            status,
        });
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_http_envelopes_never_become_success_or_refreshable() {
        for http in [401, 403, 429, 500, 503] {
            for body in [
                br#"{"status":{"code":0}}"#.as_slice(),
                br#"{"status":{"code":2634}}"#.as_slice(),
                br#"{"status":{"code":"invalid"}}"#.as_slice(),
                b"not JSON".as_slice(),
            ] {
                let result = decode_response("test", reqwest::StatusCode::from_u16(http).unwrap(), body, &[0, 2634]);
                let Err(Error::Api { status, .. }) = result else { panic!("failed HTTP was accepted") };
                assert_eq!(status.http, http);
                assert_ne!(status.code, 0);
                assert!(!status.chat_state_can_refresh());
            }
        }
        assert!(decode_response("test", reqwest::StatusCode::OK, br#"{"status":{"code":0}}"#, &[0]).is_ok());
        assert!(matches!(decode_response("test", reqwest::StatusCode::OK, b"{}", &[0]), Err(Error::Decode(_))));
        assert!(matches!(decode_response("test", reqwest::StatusCode::OK, br#"{"status":{"code":602}}"#, &[0]), Err(Error::Api { status, .. }) if status.code == 602));
    }

    #[test]
    fn retry_after_handles_seconds_http_dates_and_invalid_values() {
        let now: SystemTime = "1994-11-06T08:48:37Z".parse::<jiff::Timestamp>().unwrap().into();
        for value in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(retry_after(Some(value), now), Duration::from_secs(60), "{value}");
        }
        // Distinct from the fallback: these must really parse, including the obsolete forms.
        for value in [
            "Sun, 06 Nov 1994 08:50:37 GMT",
            "Sunday, 06-Nov-94 08:50:37 GMT",
            "Sun Nov  6 08:50:37 1994",
        ] {
            assert_eq!(retry_after(Some(value), now), Duration::from_secs(120), "{value}");
        }
        assert_eq!(retry_after(Some("Sun, 06 Nov 1994 08:00:00 GMT"), now), Duration::ZERO);
        assert_eq!(retry_after(Some(" 120 "), now), Duration::from_secs(120));
        assert_eq!(retry_after(Some("0"), now), Duration::ZERO);
        assert_eq!(retry_after(Some("9999999999999999999999999999999999"), now), Duration::from_secs(u64::MAX));
        for value in [None, Some(""), Some("-1"), Some("garbage"), Some("Sun, 31 Feb 1994 08:49:37 GMT")] {
            assert_eq!(retry_after(value, now), THROTTLE_FALLBACK);
        }
        // HTTP's rolling window differs from strptime's fixed 1969..2068 window.
        let now: SystemTime = "2070-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap().into();
        let expected: SystemTime = "2070-01-02T00:00:00Z".parse::<jiff::Timestamp>().unwrap().into();
        assert_eq!(retry_after(Some("Thursday, 02-Jan-70 00:00:00 GMT"), now), expected.duration_since(now).unwrap());

        // A date exactly 50 calendar years ahead is permitted. Even one second beyond
        // that boundary denotes the previous century, whose weekday must be checked.
        let now: SystemTime = "1994-11-06T08:48:37Z".parse::<jiff::Timestamp>().unwrap().into();
        let boundary = "2044-11-06T08:48:37Z".parse::<jiff::Timestamp>().unwrap();
        let value = boundary.strftime("%A, %d-%b-%y %H:%M:%S GMT").to_string();
        let expected: SystemTime = boundary.into();
        assert_eq!(retry_after(Some(&value), now), expected.duration_since(now).unwrap());
        let past = "1944-11-06T08:48:38Z".parse::<jiff::Timestamp>().unwrap();
        let value = past.strftime("%A, %d-%b-%y %H:%M:%S GMT").to_string();
        assert_eq!(retry_after(Some(&value), now), Duration::ZERO);
    }

    #[tokio::test]
    async fn refused_requests_apply_shared_cooldown_before_followup_network_work() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Exercise the real send path over loopback, with a private gate so throttling
        // cannot affect other tests or the process-wide production gate.
        for (http, body) in [
            (429, "malformed JSON"),
            (503, r#"{"status":{"code":0}}"#),
            (200, r#"{"status":{"code":602}}"#),
            (200, r#"{"status":{"code":210}}"#),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}/", listener.local_addr().unwrap());
            let accepted = Arc::new(AtomicUsize::new(0));
            let count = accepted.clone();
            let server = tokio::spawn(async move {
                for (status, body) in [(http, body), (200, r#"{"status":{"code":0}}"#)] {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    let mut request = Vec::new();
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let mut buf = [0; 512];
                        let n = socket.read(&mut buf).await.unwrap();
                        assert_ne!(n, 0);
                        request.extend_from_slice(&buf[..n]);
                        assert!(request.len() < 8192);
                    }
                    let response = format!(
                        "HTTP/1.1 {status} mock\r\nContent-Length: {}\r\nRetry-After: 20\r\nConnection: close\r\n\r\n{body}",
                        body.len(),
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                    socket.shutdown().await.unwrap();
                }
            });
            let api = Api {
                http: reqwest::Client::builder()
                    .no_proxy()
                    .tls_backend_preconfigured(tls_config().unwrap())
                    .timeout(REQUEST_TIMEOUT)
                    .build()
                    .unwrap(),
                base,
                gate: Arc::new(RequestGate::new()),
                session: None,
                token: None,
            };
            let error = api.get_json("test", &[], Auth::None, &[SC_OK]).await.unwrap_err();
            assert!(matches!(error, Error::Api { status, .. } if status.http == http));
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "refusal was retried");

            tokio::time::pause();
            let until = match *api.gate.cooldown.lock().unwrap() {
                Cooldown::Until(until) => until,
                _ => panic!("refusal did not establish a cooldown"),
            };
            // A separately authenticated handle must honor the same refusal.
            let other = api.with_token(Zeroizing::new("token".into()), Zeroizing::new("csrf".into()));
            let waiting = tokio::spawn(async move {
                other.get_json("test", &[], Auth::Required, &[SC_OK]).await
            });
            tokio::task::yield_now().await;
            let remaining = until.saturating_duration_since(Instant::now());
            tokio::time::advance(remaining.checked_sub(Duration::from_millis(1)).unwrap()).await;
            tokio::task::yield_now().await;
            assert!(!waiting.is_finished());
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "request escaped cooldown");
            tokio::time::advance(Duration::from_millis(1)).await;
            // Resume before the second real socket exchange: paused time can otherwise
            // auto-advance the request timeout while the OS services the loopback socket.
            tokio::time::resume();
            tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap().unwrap().unwrap();
            server.await.unwrap();
            assert_eq!(accepted.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn gate_bounds_work_and_returns_slots_on_cancellation() {
        let gate = RequestGate::new();
        let mut held = Vec::new();
        for _ in 0..MAX_REQUESTS {
            held.push(gate.acquire().await);
        }
        assert!(tokio::time::timeout(Duration::from_secs(1), gate.acquire()).await.is_err());
        drop(held.pop());
        let last = gate.acquire().await;
        assert_eq!(gate.slots.available_permits(), 0);
        drop(last);
        drop(held);
        assert_eq!(gate.slots.available_permits(), MAX_REQUESTS);
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_is_shared_extended_and_cancellable() {
        let gate = Arc::new(RequestGate::new());
        gate.defer_for(Duration::from_secs(60));
        let other = gate.clone();
        let pending = tokio::spawn(async move { drop(other.acquire().await); });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(30)).await;
        gate.defer_for(Duration::from_secs(120));
        // A shorter subsequent refusal cannot shorten the existing cooldown.
        gate.defer_for(Duration::from_secs(1));
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert!(!pending.is_finished());
        tokio::time::advance(Duration::from_secs(90)).await;
        pending.await.unwrap();
        assert_eq!(gate.slots.available_permits(), MAX_REQUESTS);
        gate.defer_for(Duration::from_secs(u64::MAX));
        assert!(tokio::time::timeout(Duration::from_secs(30), gate.acquire()).await.is_err());
        assert_eq!(gate.slots.available_permits(), MAX_REQUESTS);
    }

    #[test]
    fn independent_api_handles_and_sessions_share_the_gate() {
        let api = Api::new().unwrap();
        let other = Api::new().unwrap();
        let token = api.with_token(Zeroizing::new("token".into()), Zeroizing::new("csrf".into()));
        assert!(Arc::ptr_eq(&api.gate, &other.gate));
        assert!(Arc::ptr_eq(&api.gate, &token.gate));
    }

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
