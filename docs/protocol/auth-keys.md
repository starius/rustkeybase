# Keybase auth, keys, sigchain and per-user keys: implementation spec

Extracted from the official Go client at `/home/user/src/keybase-client/go` (version string `6.6.3`, `libkb/version.go:7`).
All citations are `path:line` relative to that `go/` directory. "Unclear" means the Go source does not settle it and
it needs a live check. Live-verified by rustkeybase M2 (Dec 2026): TLS with only the pinned CA (rustls/webpki),
`user/lookup`, `sig/get?c3=1`, long-form NIST (`sesscheck` answers `X-Keybase-Auth-NIST: verified`) and
`key/fetch_per_user_key_secrets`; everything else is still unverified.

Goal of this document: a Rust client that operates AS an existing paper-key device (no new device provisioned,
no passphrase, no Go daemon), with a later-phase option to provision a new device from a paper key.

Contents: 0 overview/recommended v1 flow, 1 HTTP API, 2 paper key, 3 login/provisioning, 4 user + sigchain,
5 per-user keys, 6 shared encodings (msgpack, packets), 7 open questions/risks.

---------------------------------------------------------------------------------------------------

## 0. Recommended v1 flow (operate as the paper-key device)

This is exactly what the Go `LoginOneshot` engine does (`engine/login_oneshot.go:109-130`, `:51-76`, `:78-84`):

1. Normalise the 13-word paper phrase, scrypt it, derive the Ed25519 signing key + Curve25519 DH key (section 2).
2. Resolve the user: `GET user/lookup?username=<name>` (or `GET key/owner/device?kid=<sigKID>` to find uid + device id
   from the KID alone, `libkb/device_with_keys.go:126-140`).
3. Load + verify the user's sigchain, and confirm that the paper signing KID is a live sibkey bound to a device of type
   `backup`, and that the paper encryption KID is a live subkey (section 4). This yields `deviceID`.
4. Authenticate every API request with a self-signed NIST token in `X-Keybase-Session` (section 1.5). No login call,
   no passphrase, no cookie, no CSRF token. Check with `GET sesscheck` (`engine/login_oneshot.go:78-84`).
5. To read PUKs: `GET key/fetch_per_user_key_secrets` and decrypt the box with the paper DH key (section 5).

There is NO need for the `login` / `getsalt` / pdpka path (section 3.1) at all for a paper-key-only account.

---------------------------------------------------------------------------------------------------

## 1. HTTP API basics

### 1.1 Base URL and path

- Production server URI: `https://api-1.core.keybaseapi.com` (`libkb/constants.go:19`).
  `ServerLookup` returns it when cert pinning is on; when pinning is disabled it returns `https://keybase.io`
  (`libkb/client.go:239-255`, `ProductionSiteURI` `libkb/constants.go:26`). Staging is `https://stage0.keybase.io`.
- API path prefix: `/_/api/1.0` (`libkb/constants.go:86-88`).
- Request URL = `<server>/_/api/1.0/<endpoint>.json` (`libkb/api.go:494-505`; `.json` is appended unless `UseText`).
  Example: `https://api-1.core.keybaseapi.com/_/api/1.0/user/lookup.json?username=foo`.
- GET: args in the query string (`libkb/api.go:154-158`, `url.Values.Encode()`).
- POST: body is `application/x-www-form-urlencoded; charset=utf-8` of the args, OR (if a JSON payload is set)
  `application/json` (`libkb/api.go:160-194`). Go panics if both are set. Bools are `"1"`/`"0"`, ints decimal
  (`libkb/http.go:67-80`).
- Default HTTP success status is 200; application errors come back as HTTP 200 with a non-zero `status.code`
  (`libkb/api.go:451-468`, `:870-897`).

### 1.2 Pinned CA (verbatim from `libkb/ca.go:42-78`, constant `APICA`)

TLS config: `RootCAs` is set to ONLY this pool (the system roots are NOT used), `MinVersion = TLS 1.2`
(`libkb/client.go:194-199`). The same CA is used for hosts `api.keybase.io`, `api-0.core.keybaseapi.com`,
`api-1.core.keybaseapi.com` (`libkb/ca.go:12-21`). HTTP/2 is allowed (`ForceAttemptHTTP2`, `libkb/client.go:176`).
The cert is a self-signed root CA (subject = issuer = `C=US, ST=NY, L=New York, O=Keybase LLC, OU=Cert Authority,
CN=keybase.io/emailAddress=ca@keybase.io`; valid 2023-12-31 to 6023-12-31; SHA-256 fingerprint
`30:20:77:FC:7A:D7:E3:0E:9F:78:A0:B9:37:9E:7D:0C:9E:C2:C3:71:41:79:D6:48:84:32:A6:77:B0:AE:AC:D3`).
The server's leaf cert is not in the repo; it must chain to this root and match the hostname.

```
-----BEGIN CERTIFICATE-----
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
```

### 1.3 Required / sent headers (`libkb/api.go:618-676`)

| Header | Value | Notes |
|---|---|---|
| `X-Keybase-Session` | NIST token (section 1.5) or legacy session id | sent when the call needs a session |
| `X-CSRF-Token` | legacy csrf token | ONLY with legacy cookie-style session, never with NIST |
| `User-Agent` | Go: `<GOOS>:Keybase CLI (<go version>):6.6.3` (`libkb/constants.go:97`); rustkeybase: `rustkeybase/<version> (<os>)` for API requests and proof fetches | identifies this independent client; live acceptance by the service and proof websites has not been tested for this format |
| `X-Keybase-Client` | Go: `keybase.io go client v6.6.3 linux`; rustkeybase: `rustkeybase v<version> <os>` (`HeaderVersion()`, `libkb/api.go:150-152`, platform string `libkb/env.go:2059-2071`) | sent on every request |
| `X-Keybase-Device-ID` | 32-hex device id | only when session type != NONE and device id is known |
| `X-Keybase-Install-ID` | install id | optional |
| `X-Keybase-Log-Tags` | log tags | optional, ignore |

The server may answer with `X-Keybase-Client-Upgrade-To`, `X-Keybase-Upgrade-URI`, `X-Keybase-Upgrade-Message`
(base64) and `X-Keybase-Auth-NIST` (`verified` | `failed`) (`libkb/api.go:560-585`). Verified live: the server
accepts an honest `X-Keybase-Client` (rustkeybase sends `rustkeybase v<crate version> <os>`) for login, PUK, chat
and device provisioning.

### 1.4 Response shape

Every JSON reply has a top-level `status` object (`libkb/interfaces.go:285-290`):

```json
{"status": {"code": 0, "name": "OK", "desc": "...", "fields": {"k": "v"}}, ...endpoint fields...}
```

`code == 0` is OK. Notable codes (`protocol/keybase1/constants.go`): 100 input error, 202 bad session,
205 not found, 901 key not found, plus others. A call fails unless `status.code` is in the allowed set for that call
(default `{0}`, `libkb/api.go:480-493`). Parse the body as JSON with arbitrary-precision numbers (Go uses `UseNumber`).
Endpoints with other allowed codes: `user/lookup` allows `0, 205 (not found), SCDeleted`.

### 1.5 Session authentication: NIST (the passphrase-less path)

Session types per call: NONE (no auth), OPTIONAL, REQUIRED (`libkb/api.go:225-250`). When the active device is
unlocked, `getNIST` generates a NIST and `fixHeaders` sends it as `X-Keybase-Session` and sends NO csrf header
(`libkb/api.go:618-621`). Only when no NIST is available does it fall back to the legacy session+csrf pair
(`:622-647`). So: **a device signing key alone is enough to authenticate API calls.** Source: `libkb/nist.go`.

NIST = "Non-Interactive Session Token". Constants (`libkb/nist.go:28-48`): version `34`, lifetime 52 h (187200 s),
sessionID 16 random bytes, short-hash length 19, `CanonicalHost = "keybase.io"` (`libkb/constants.go:510`),
signature prefix `"Keybase-Auth-NIST-1"` (`kbcrypto/signature_prefix.go:15`).

Payload that is signed (msgpack ARRAY, `toarray`; `libkb/nist.go:233-245`, built `:299-380`):

```go
type nistPayload struct {
	_struct   bool `codec:",toarray"`
	Version   sessionVersion // int 34
	Mode      nistMode       // int 1 (signature mode)
	Hostname  string         // "keybase.io"   (msgpack str)
	UID       []byte         // 16 bytes (hex-decode of uid)       (msgpack bin)
	DeviceID  []byte         // 16 bytes (hex-decode of device id) (msgpack bin)
	KID       []byte         // 35-byte binary KID of the SIGNING key (0x01 0x20 <32> 0x0a)
	Generated int64          // unix seconds now
	Lifetime  int64          // 187200
	SessionID []byte         // 16 random bytes
}
```

Signature: Ed25519 over `"Keybase-Auth-NIST-1" || 0x00 || msgpack(payload)` (`kbcrypto/signature_prefix.go:41-44`,
`SignInfoV2` `kbcrypto/nacl_signing_key.go:96-113`; only the 64-byte `Sig` is used, the rest of the NaclSigInfo is dropped).

Token ("long form", what you send), `libkb/nist.go:247-257`, `:350-362`:

```go
type nistSig struct {            // msgpack array of 4
	Version sessionVersion       // 34
	Mode    nistMode             // 1
	Sig     []byte               // 64 bytes (bin)
	Payload nistPayloadShort     // msgpack array of 6, below
}
type nistPayloadShort struct {   // msgpack array of 6
	UID []byte; DeviceID []byte; Generated int64; Lifetime int64; SessionID []byte
	OldNISTHash []byte           // nil (msgpack nil 0xc0) unless a previous NIST was confirmed; 19-byte short hash
}
```

`X-Keybase-Session: base64_std(msgpack(nistSig))` (`NISTToken.String`, `libkb/nist.go:97`).
You may always send the long form. Optional "short form" (bandwidth saver): after the server replies
`X-Keybase-Auth-NIST: verified` for a token, send `base64(msgpack([34, 2, sha256(longTokenBytes)[0:19]]))`
(`nistHash`, mode 2, `libkb/nist.go:259-263`, `Token()` `:~430`); on `failed` regenerate. A NIST can be reused for
26 h (it is regenerated when within 26 h of expiry, `nistExpirationMargin`).

Msgpack details that matter byte-wise: Go `codec` with `WriteExt=true` (`kbcrypto/kbpackets.go:161-165`):
byte slices are `bin`, strings are `str`, integers use the smallest representation (positive ints as uint formats).
Use minimal-width ints (the `rmp` default). Whether the server re-encodes the payload or verifies the bytes you
sent is unclear; minimal encoding is the safe choice since it matches Go.

Also needed in practice: the device's own `deviceID` and `uid` (from `key/owner/device` or from the sigchain),
and an accurate clock (server rejects stale `Generated`; the Go client also tracks `Date` header skew,
`libkb/api.go:524-545`).

Validation call: `GET sesscheck` with a required session (`engine/login_oneshot.go:78-84`).

### 1.6 Legacy session (for reference only, needs the passphrase)

`POST login` returns `session`, `csrf_token`, `uid`, `me.basics.{username,passphrase_generation,eldest_seqno}`
(`libkb/passphrase_login.go:123-139`, `:141-176`). Subsequent calls send `X-Keybase-Session: <session>` and
`X-CSRF-Token: <csrf_token>` (`libkb/api.go:622-647`). Go keeps a cookie jar for "cookied" clients
(`api.getCli(needSession)`, `libkb/api.go:134-147`), but the header form above is what `fixHeaders` sets. See 3.1.

### 1.7 Endpoint table (args exact)

| Endpoint | Method | Session | Args | Reply fields used |
|---|---|---|---|---|
| `user/lookup` | GET | NONE | by uid: `uid=<hex>`, `load_deleted=1` (`libkb/loaduser.go:571-578`). By name: `username=<name>` (key chosen by `ToLookup()`, `libkb/resolve.go:320-345`), `multi=1`, `load_deleted_v2=1`, `fields=basics[,public_keys,pictures]` | `them` (object for uid form; ARRAY for `multi=1`): `id`, `basics.{username,status,id_version,salt}`, `public_keys.all_bundles[]` |
| `sig/get` | GET | OPTIONAL | `uid`, `low=<seqno int>`, `read_deleted=0/1`, `c3=1` (unstubbed; `2` allows stubs) (`libkb/sig_chain.go:255-263`) | `status`, `sigs[]` (section 4.3) |
| `key/owner/device` | GET | NONE | `kid=<hex sig KID>` (`libkb/device_with_keys.go:126-140`) | `uid`, `device_id`, `device_name`, `device_ctime` |
| `key/fetch_per_user_key_secrets` | GET | REQUIRED | `generation=<int, highest gen we already hold, 0 if none>`, `device_id=<hex>` (`libkb/per_user_key.go:550-570`) | `box` (nullable), `prevs[]` |
| `sesscheck` | GET | REQUIRED | none | status only |
| `merkle/root`, `merkle/path` | GET | | deferred | |
| `key/multi` | POST JSON | REQUIRED | see 3.3 | |
| `key/add` | POST form | REQUIRED | single delegation (aggregated into `key/multi` normally) | |
| `device/update` | POST form | REQUIRED | `device_id,type,lks_server_half,ppgen,lks_client_half,kid,platform` (`libkb/post.go:210-239`) | |
| `getsalt`, `login` | GET/POST | NONE | 3.1 | |

Retries/timeouts: `NewRetryAPIArg` sets a short initial timeout with retry/backoff (`libkb/apiarg.go:46-53`);
not protocol-relevant.

---------------------------------------------------------------------------------------------------

## 2. Paper key

### 2.1 Phrase format

- Words come from the BIP-39 English list (2048 words) (`libkb/secwords.go:~69` onward, comment cites BIP-0039).
- Constants (`libkb/constants.go:563-576`): `PaperKeySecretEntropy=117`, `PaperKeyIDBits=22`,
  `PaperKeyVersionBits=4`, `PaperKeyVersion=0`, `PaperKeyWordCountMin=13`, `PaperKeyNoPrefixLen=11`.
  Total entropy 143 bits, `ceil(143/log2(2048)) = 13` words (`libkb/paperkey_phrase.go:20-34`, `libkb/secwords.go:14-20`).
- Normalisation (`libkb/paperkey_phrase.go:35-39`): trim, lowercase, split on whitespace, join with single space.
  This normalised string is the scrypt password.
- Version = `sha256(lastWord)[31] & 0x0f` (`libkb/paperkey_phrase.go:86-93`); must equal 0 for current paper keys
  (`libkb/passphrase_helper.go:282-291`). Validation also requires all words to be in the list and `>= 13` words
  (`libkb/passphrase_helper.go:251-295`).
- The first two words ("prefix", `Prefix()`, `libkb/paperkey_phrase.go:66-69`) are stored by the server as the
  paper device NAME (`NewPaperDevice(prefix)`, `libkb/device.go:49-65`, `engine/paperkey_gen.go:~241`). A user may type
  only the last 11 words if the client prepends the expected prefix (`PaperChecker.Automutate`,
  `libkb/passphrase_helper.go:238-247`). For the Rust client require the full 13 words (or prepend the prefix taken from the
  device name in the sigchain).
- No bit-decoding of words is involved: the phrase text itself is the secret fed to scrypt.

### 2.2 Key derivation (`engine/paperkey_gen.go:101-190`)

```go
key, _ := scrypt.Key(phrase.Bytes(), nil /*salt = empty*/, 32768, 8, 1, 128)   // N=2^15, r=8, p=1, 128 bytes out
stream := key                                                                 // NewPassphraseStream
sigSeed := stream[32:64]    // EdDSASeed()   (libkb/passphrase_stream.go:49-64, :94-104)
dhSeed  := stream[64:96]    // DHSeed()
// stream[0:32] = pwhash (unused), stream[96:128] = LKS client half (unused for paper keys)
pub, priv, _ := ed25519.GenerateKey(bytes.NewReader(sigSeed))   // standard Ed25519: priv=seed(32), pub = ed25519 pub
dhPub, dhPriv, _ := box.GenerateKey(bytes.NewReader(dhSeed))    // dhPriv = dhSeed raw; dhPub = X25519(dhPriv, basepoint 9)
```

Rust: `scrypt` with `log_n=15, r=8, p=1, len=128`, empty salt, password = normalised phrase bytes.
Ed25519 signing key from the 32-byte seed. DH secret = the 32 raw bytes (X25519 clamps internally);
public = `x25519_basepoint(secret)`.

### 2.3 KID format (`kbcrypto/nacl_signing_key.go:14-60`, `kbcrypto/algotype.go:16-17`, `libkb/naclwrap.go:200-215`)

Binary KID = `0x01 || type || 32-byte public key || 0x0a` (35 bytes); string KID = lowercase hex (70 chars).

| Key | type byte | hex prefix | hex suffix |
|---|---|---|---|
| Ed25519 signing | `0x20` | `0120` | `0a` |
| Curve25519 DH (NaCl box) | `0x21` | `0121` | `0a` |

PGP KIDs use other type bytes (`0x00`-`0x13`, `0x16`); ignore them for v1 (section 7).
Other id formats: UID = 16 bytes hex, last byte `0x00` or `0x19`; DeviceID = 16 bytes hex, last byte `0x18`
(`libkb/device.go:12-24`, `protocol/keybase1/extras.go:33-36,447-456`). Device type strings: `desktop`, `mobile`, `backup` (paper),
`none` (`protocol/keybase1/extras.go:1986-1989`). Device status active = `1` (`libkb/constants.go:466`).

---------------------------------------------------------------------------------------------------

## 3. Logging in with an existing device key

### 3.1 Passphrase login (pdpka). NOT needed for v1; included for completeness

1. `GET getsalt?email_or_username=<x>&pdpka_login=1` returns `salt` (hex) and `login_session` (base64)
   (`libkb/login_session.go:158-190`). (`getsalt?uid=<uid>` returns only `salt`, `:202-222`.)
2. Stretch the passphrase with Triplesec v3 (salt = the getsalt salt), `DeriveKey(128)`; stream layout
   pwhash[0:32], eddsa[32:64], dh[64:96], lks[96:128] (`libkb/passphrase_stream.go:15-70`). Triplesec is a heavy,
   non-standard cipher; not worth implementing.
3. For both `pdpka5` (Ed25519 seed = stream[32:64]) and `pdpka4` (seed = stream[0:32]) sign this exact JSON
   (Go struct field order, NOT sorted; `libkb/pdpka.go:44-117`):

```json
{"body":{"auth":{"nonce":"<16 random bytes hex>","session":"<base64 login_session>"},"key":{"host":"keybase.io","kid":"<hex sig kid>","username":"<name>"},"type":"auth","version":1},"ctime":<unix>,"expire_in":86400,"tag":"signature"}
```
   (`key` also may hold `email` or `uid` instead of `username`; omitted when empty, order `email,host,kid,uid,username`.)
   The "signature" string is a version-0 `NaclSigInfo` packet, base64 (section 6.2), payload attached.
4. `POST login` with form args `email_or_username`, `pdpka4`, `pdpka5` (`libkb/passphrase_login.go:141-155`,
   `libkb/pdpka.go:150-155`). Allowed status codes: OK, `SCBadLoginPassword`, `SCBadLoginUserNotFound`. Reply
   (`libkb/passphrase_login.go:123-139`): `session`, `csrf_token`, `uid`, `me.basics.username`,
   `me.basics.passphrase_generation`, `me.basics.eldest_seqno`.

### 3.2 Paper key without passphrase: how Go does it

- `LoginWithPaperKey` (`engine/login_with_paperkey.go:55-120`): finds the paper device in the loaded user's key family
  (`findPaperKeys`/`matchPaperKey`, `engine/common.go:16-106`), regenerates the keys with `PaperKeyGen{SkipPush:true}`,
  installs them as a "provisioning key active device" (`m.WithProvisioningKeyActiveDevice`), which authenticates
  through NIST (`libkb/active_device.go:69-86`: `nistFactory: NewNISTFactory(g, uv.Uid, d.deviceID, d.signingKey)`).
  It then fetches the LKS client half (`fetchLKS`: `GET passphrase/recover?kid=<paper enc KID>` → `ctext` sealed
  to the paper key's encryption key, `passphrase_generation`) to protect its local device keys. Our keys live in the
  vault, but a device needs the LKS client half to approve new devices (kex2 `ppsEncrypted`) and make paper keys, so we
  fetch and keep it too (kex2.md §6.2).
- `LoginOneshot` (`engine/login_oneshot.go`): the cleanest model for v1. Steps: load user by username, regenerate
  keys (`PaperKeyGen{SkipPush:true, UID}`), look up the device by sig KID in the user's key info
  (`upak.FindDeviceKey(kid)`), fail if revoked, set device id + name, activate as the session device, then `sesscheck`.
  "the existence of the login won't hit the user's sigchain".
- `PaperKeyPrimary` (`engine/paperkey_primary.go:62-84`) is what makes the FIRST paper key at signup (random 13-word
  phrase, `MakePaperKeyPhrase(0)`). Accounts created with only a random passphrase + paper key are fully
  operable via the NIST path above.

Matching the paper key to the account (what `matchPaperKey` verifies): the derived sig KID must equal the sibkey of a
`backup`-type device and the derived enc KID must equal that same device's encryption subkey
(`engine/common.go:67-94`, uses `ckf.GetSibkeyForDevice`/`GetEncryptionSubkeyForDevice`, `libkb/keyfamily.go:1091+`).

### 3.3 Provisioning a NEW device via paper key (implemented in F2: `crates/kbcore/src/provision.rs`)

Go: `PaperProvisionEngine` (`engine/paperprovision.go:55-130`) -> `paper()` (`:132-170`) ->
`DeviceWrap` -> `DeviceKeygen.Push` (`engine/device_keygen.go:129-207`).

Steps:
1. Regenerate the paper keys (2.2); `GET key/owner/device?kid=` to get uid; check it equals the user.
2. Generate fresh random Ed25519 (device sig) and Curve25519 (device enc) keys, new device id
   (`NewDeviceID`: 15 random bytes + `0x18`, hex), device name, type `desktop`/`mobile`.
3. Authenticate with a NIST signed by the PAPER signing key (paper device id). Needed for `key/multi`.
4. Build TWO v1 sigchain links, each with `libkb.Delegator` (`libkb/delegatekey.go`), using the standard link envelope
   (`ProofMetadata.ToJSON2`, `libkb/kbsig.go:372-545`):
```json
{"body":{"device":{...},"key":{"eldest_kid":"<user eldest>","host":"keybase.io","kid":"<SIGNER kid>","uid":"<uid>","username":"<name>"},
         "merkle_root":{"ctime":..,"hash":"..","hash_meta":"..","seqno":..},"sibkey":{...},"type":"sibkey","version":1},
 "client":{"name":"keybase.io go client","version":"6.6.3"},"ctime":<unix>,"expire_in":504576000,"prev":"<hex prev link id>","seqno":<n>,"tag":"signature"}
```
   JSON keys are serialised in sorted order (Go map -> `jsonw`), no whitespace (`jw.Marshal`, `libkb/kbsig.go:754-761`).
   `expire_in` = 16 years = 504576000 (`libkb/constants.go:213-217`). `merkle_root` is included when the client has a
   last-known Merkle root (`libkb/kbsig.go:466-470`; whether the server requires it is unclear). `high_skip` is only
   emitted behind a feature flag (`libkb/kbsig.go:430-455`); omit.
   - Link A, type `sibkey`, signed by the PAPER sig key (the "existing key", `kid` in `body.key` = paper sig KID):
     `body.sibkey = {"kid":"<new sig kid>","reverse_sig":"<sig>"}`, `body.device = {"id","kid":"<new sig kid>","name","status":1,"type"}`
     (`mtime`/`ctime` deleted, `libkb/device.go:107-135`, `libkb/kbsig.go:600-672`).
     `reverse_sig` = the NEW sig key's signature (v0 NaclSigInfo, base64) over the same JSON with
     `reverse_sig:null` (`Delegator.Run`, `libkb/delegatekey.go:158-205`; same ctime/merkle_root/seqno/prev).
   - Link B, type `subkey`, signed by the NEW sig key (`encSigner`): `body.subkey = {"kid":"<new enc kid>","parent_kid":"<new sig kid>"}`,
     `body.device = {"id","kid":"<new enc kid>","status":1}` (name and type removed for subkeys). seqno = A.seqno+1,
     prev = linkID(A) = sha256(A's JSON bytes).
   Both are signed with plain v0 `NaclSigInfo` over the JSON bytes (`SignJSON`, `libkb/kbsig.go:754-761`), so they are
   "sig version 1" links even though v2 is the default for other link kinds.
5. POST `key/multi` with a JSON body (`libkb/delegatekeyaggregator.go:20-91`):
```json
{"sigs":[{"sig_id_base":"..","sig_id_short":"..","sig":"<b64 NaclSigInfo>","type":"sibkey","is_remote_proof":"0",
          "public_key":"<new sig kid hex>","eldest_kid":"<user eldest>","signing_kid":"<paper sig kid>"},
         {"...":"same keys, type:\"subkey\", public_key:<new enc kid>, signing_kid:<new sig kid>"}],
 "per_user_key":{"boxes":[{"generation":N,"box":"<b64 packet>","receiver_kid":"<new enc kid>"}],"generation":N}}
```
   (each sig item is the flattened string map of `Delegator.post` args, `libkb/delegatekey.go:232-285`; `sig_id_base` =
   hex sha256 of the NaclSigInfo packet body, `sig_id_short`= see `SigID.ToShortID`, unclear exact form: derive from
   `protocol/keybase1/extras.go`.) The PUK box for the new device: `NewPerUserKeyBox(latestSeed, receiver=new enc key,
   sender=PAPER enc key, generation)` (`engine/device_keygen.go:399-455`, `libkb/per_user_key.go:61-82`, format in section 5.2).
   If the user has no PUKs yet nothing is boxed.
6. Also done by Go: `device/update` with LKS server half / client-half-recovery (`libkb/post.go:210-239`). LKS is the
   Go client's local key storage scheme. Whether the server REQUIRES `device/update` for a device to show up or work is
   unclear (the device record itself comes from `body.device` in the sibkey link). `DeviceKeygen.pushLKS` errors if LKS is
   absent (`engine/device_keygen.go:349-376`), so the Go client always sends it. Test against the server.
7. Go then also self-checks the post with a Merkle check (`MerkleCheckPostedUserSig`); deferable.

Creating the PUK link for the very first PUK is not needed here (paper provisioning only re-boxes an existing PUK).

Live-verified by rustkeybase F2 (Dec 2026, test account A; the official CLI then lists the device, verifies the chain,
reads our messages as from the new device, and rotates our PUK on a later revoke):
- `key/multi` with exactly the two sigs and the `per_user_key` section above is accepted under the paper key's NIST;
  `device/update` (LKS) is NOT needed: the device record comes from the sibkey link, and it works for API, chat and PUK fetch.
  It is needed for `passphrase/recover` with the device's own key to work later, though, so since Dec 2026 we post it
  after the device is on the chain, as Go's `pushLKS` does (kex2.md §6.2).
- `merkle_root` was included (latest verified root: `ctime`, `hash` = 128-hex SHA-512 root, `hash_meta`, `seqno`), as Go does.
- `sig_id_short` = base64url without padding of the first 27 bytes of the sig id base (`SigID.ToShortID`).
- `client` = `{"name":"rustkeybase","version":"<crate version>"}` (the official client and the server accept it;
  the Go client puts `keybase.io go client` there).
- The device is visible in the Merkle tree within seconds; we poll our anchored chain like `MerkleCheckPostedUserSig`.
- Name checks: `GET device/check_name?username=&devicename=` (no session) answers 0, 1408 `DEVICE_NAME_IN_USE` (also for
  normalized duplicates, e.g. `CLI a` vs `cli-a`) or 1404 `DEVICE_BAD_NAME`. Client-side rules: `libkb.CheckDeviceName`
  (`libkb/checkers.go:19-21,69-90`) and the duplicate check against all device names (`engine/login_provision.go:545-625`).
- Paper provisioning creates no ephemeral keys (`EkReboxer` is nil); Go makes the device EK lazily for exploding messages (F6).

---------------------------------------------------------------------------------------------------

## 4. Loading a user and verifying keys

### 4.1 What Go does vs what we can do

Go's `LoadUser` combines (a) Merkle-tree leaf lookup (gives the user's *eldest KID*, sigchain tail triple, id version),
(b) `user/lookup` (basics + key bundles), (c) `sig/get` (links), then replays the chain to compute the
ComputedKeyFamily (`libkb/loaduser.go:435-520`, `libkb/sig_chain.go:882-950`).

Minimal-but-sound v1 (ESSENTIAL):
- `user/lookup` -> `uid`, username, `public_keys.all_bundles`.
- `sig/get` (all links from seqno 1, c3=1).
- Per link: hash chain (prev), seqno continuity, signer checks, signature verification, uid/username match.
- Replay delegation/revocation to compute active sibkeys/subkeys and devices; require the paper sibkey to be an active
  sibkey of a `backup` device (3.2) and the PUK link KIDs to match (section 5).
- Pick the current subchain (reset handling).

DEFERABLE (with stated trust cost): Merkle tree check (server could hide new links/revocations or fork you; also it is
Go's source of the *eldest KID* and of tail binding, `libkb/sig_chain.go:1291+`, `libkb/merkle_client.go`), stubbed
v2 links (request `c3=1` to avoid them), `high_skip`, hard-coded legacy fixups, PGP-signed links, proof links, team links.

### 4.2 user/lookup reply (fields used)

Live reply for `username=<name>&fields=basics,public_keys` (no `multi`): `them` is an OBJECT. Besides `all_bundles` the server
also sends `public_keys.{sibkeys,subkeys,families,eldest_kid,eldest_key_fingerprint,pgp_public_keys}`, which are unauthenticated hints.
Modern uids are derived from the name: `uid = hex(sha256(lowercase(username))[0:15]) || "19"` (`libkb.UsernameToUID`,
`libkb/uid.go:83`); Go checks this for name lookups (`CheckUIDAgainstUsername`), so a client should too (legacy uids end in `00`).
`them.id` (uid hex), `them.basics.username`, `them.basics.status`, `them.basics.id_version`, `them.basics.salt`,
`them.public_keys.all_bundles: [string]` (`libkb/user.go:55-93`, `libkb/keyfamily.go:135-138`).
Each bundle string is either a PGP armored block (starts `-----BEGIN PGP`) or, for NaCl keys, the hex KID
(`libkb/generickey.go:101-113`). Every KID that appears in a delegation MUST be present in `all_bundles` or the
replay fails with KeyFamilyError (`libkb/keyfamily.go:607-615`, `InsertEldestLink` `:378-390`). Go ignores bundles it
cannot parse (`:446-458`). Go does not read any eldest/subkey lists from `public_keys` itself.

### 4.3 sig/get reply and link wire format

`GET sig/get?uid=<uid>&low=0&read_deleted=0&c3=1` -> `{"status":{...},"sigs":[ link, link, ...]}`
(`libkb/sig_chain.go:288-410`). If status is `SCDeleted` the user is deleted (stop); other non-OK codes are logged and
ignored by Go. Links come ordered by seqno (ascending), and Go drops links with `seqno <= low`.

Each element (`ImportLinkFromServer`, `libkb/chain_link_parse_2.go:154-213`) is a JSON object. In order of checks:
1. If it has string `s2`: a STUBBED v2 outer link (base64 msgpack outer link). Not produced with `c3=1`; if seen,
   stubbing is only allowed for types track/untrack/announcement and unsupported types (`libkb/chain_link_v2.go:~79-100`).
2. Else `sig_version` (int, must be nonzero) and optional `sig`:
   - `sig_version==1`, `sig` is PGP armor -> PGP link (defer).
   - `sig_version==1` and no PGP sig -> **v1 NaCl link**: fields `si1` (base64 of the raw 64-byte Ed25519 signature) and
     `payload_json` (the inner JSON as a JSON string, to be un-escaped to get the exact signed bytes). Importer:
     `libkb/chain_link_parse_2.go:388-438`.
   - `sig_version==2` -> **v2 link**: fields `si2` (base64 msgpack `sig2Imploded`) and `payload_json`. Importer:
     `:495-603`.
3. Optional extra fields: `merkle_seqno` (int, server hint, unverified), `proof_text_full`, `kid` (PGP only).
   Live: a NaCl v1 link is exactly `{"seqno", "sig_version": 1, "merkle_seqno", "payload_json", "si1"}`.

**v1 link**: `payload_json` bytes `P` are the signed message. `linkID = sha256(P)`. Signature verified as
`Ed25519.verify(pubkey(kid), msg = P, sig = base64dec(si1))` with NO prefix (`NaclSigInfo.Version` 0,
`kbcrypto/nacl_sig_info.go:117-123`; `SignInfoV0` `kbcrypto/nacl_signing_key.go:62-76`). `kid` = `P.body.key.kid`.
P must start with `{` (`isJSONObject`). Go has a table of ~45 ancient link IDs with whitespace fixups
(`libkb/chain_link_parse_2.go:~23-70`, `getFixedPayload` `libkb/chain_link.go:1085-1110`); ignore unless an old account fails.

**v2 link**: `si2` = base64 of msgpack ARRAY `[sig(64 bytes), outerLink(array), numFields(int)]`
(`libkb/chain_link_parse_2.go:440-445`, `decodeSig2Imploded` `:~365-380`). The server strips `prev`/`curr`/`seqno`
from the imploded outer link because they are derivable from the inner JSON. Reconstruct the signed bytes:
```
innerLinkID = sha256(P)                                   // P = payload_json bytes
ol.Curr = innerLinkID; ol.Prev = P.prev (hex->bytes, nil if null); ol.Seqno = P.seqno; ol.SeqType = (0 -> 1 "PUBLIC")
outerBytes = msgpack_array_of_numFields( version=2, seqno, prev, curr, type, seqtype, ignore_if_unsupported, high_skip_seqno, high_skip_hash )
             // truncated to numFields in {5,6,7,9} (EncodePartial, libkb/chain_link_v2.go:395-440)
linkID = sha256(outerBytes)                                // NOTE: the v2 link id is the hash of the OUTER link
Ed25519.verify(pubkey(P.body.key.kid), msg = outerBytes, sig)   // again no prefix
```
Field layout (`libkb/chain_link_v2.go:215-230`): `OuterLinkV2` is a msgpack array of
`[version:int, seqno:int, prev:bin32|nil, curr:bin32, type:int, seqtype:int, ignore_if_unsupported:bool, high_skip_seqno:int|nil, high_skip_hash:bin32|nil]`.
`numFields` 5 = first five, 6 = +seqtype, 7 = +ignore flag, 9 = all. The outer `type` int comes from the inner `body.type`
via `SigchainV2TypeFromV1TypeAndRevocations` (`libkb/chain_link_v2.go:516-585`): eldest=1, web_service_binding=2
(9 if the body has a `revoke`), track=3, untrack=4, revoke=5, cryptocurrency=6 (10 w/ revoke), announcement=7,
device=8, sibkey=11, subkey=12, pgp_update=13, per_user_key=14, wallet.stellar=15, wot.vouch=16/17, wot.react=18,
team.* = 33+. You must assert outer fields match the inner JSON: version, seqno, prev, curr, type, seqtype,
ignore_if_unsupported, high_skip (`AssertFields`, `libkb/chain_link_v2.go:622-690`). "has revoke" =
`body.revoke.{sig_id|sig_ids[0]|kid|kids[0]}` exists (`libkb/chain_link_parse_2.go:~290-306`). Inner `body.version` must be 2 for si2 links and 1 for si1.

User sigchain "sig3" (`Keybase-Sigchain-3`, fields `i`,`o`,`s`) is team-only; the user-chain importer does not handle it.

### 4.4 Inner link JSON (what you parse)

Fields read from P (`libkb/chain_link.go:638-720`): `body.key.{kid,eldest_kid?,fingerprint?,username,uid}`,
`prev` (hex or null), `body.type`, `body.version`, `ctime` (unix int), `seqno`, `expire_in` (-> etime = ctime+expire_in;
but see below), `seq_type?`, `ignore_if_unsupported?`, `high_skip{seqno,hash}?`, `body.merkle_root.{seqno,hash_meta}`,
`client.{name,version}`. `username` and `uid` of every link must equal the user (`CheckNameAndID`,
`libkb/chain_link.go:1017-1035`). Key expiry in the sigchain is IGNORED: `HonorSigchainExpireTime` returns 0
(`libkb/expire_times.go:18`), so delegated keys never expire; only revocation matters.

Type-specific bodies (`libkb/id_table.go`):

| `body.type` | Section | Effect |
|---|---|---|
| `eldest` (`:762-780`) | `body.key.kid` is the eldest key; optional `body.device` | starts a new subchain; delegates eldest as sibkey |
| `sibkey` (`:802-836`) | `body.sibkey.{kid, reverse_sig}`, `body.device?` | signer (active sibkey) delegates new SIBKEY |
| `subkey` (`:870-896`) | `body.subkey.{kid, parent_kid}` | signer delegates a SUBKEY (device encryption key) |
| `revoke` (`:1267-1300`, `libkb/chain_link.go:520-575`) | `body.revoke.{kid? kids[]? sig_id? sig_ids[]?}`, `body.device?` | revokes keys / delegations; any link type may carry a `revoke` section |
| `device` (`:1024-1040`) | `body.device` | device metadata only |
| `per_user_key` (`:914-960`) | `body.per_user_key.{signing_kid, encryption_kid, generation, reverse_sig}` | publishes PUK generation |
| `pgp_update`, `web_service_binding`, `track`, `untrack`, `cryptocurrency`, `announcement`, `wallet.stellar`, `wot.*` | | no key effect for v1 (but must still be hash-chained; unknown types: Go treats as generic) |

`body.device` = `{"id":"<hex>","kid":"<hex>","name":"<str>","status":1,"type":"desktop|mobile|backup"}` (`libkb/device.go:36-45`).
Subkey links carry device `{id,kid,status}` only.

### 4.5 Replay algorithm (`verifySubchain`, `libkb/sig_chain.go:742-880`; `VerifyChain` `:424-502`)

Chain-level (`VerifyChain`): for i>0, `links[i-1].id == links[i].prev`, `seqno[i-1]+1 == seqno[i]`, uid/username match.
First link of the whole chain must be seqno 1 (`:889-893`).

Current subchain (`cropToRightmostSubchain`, `:628-728`): given the user's current eldest KID `E`
(Go: from Merkle leaf; v1 without Merkle: `ToEldestKID` of the LAST link = `body.key.eldest_kid` else `body.key.kid`,
`libkb/chain_link.go:1535-1543`): if the last link's eldest != E there is no current subchain (account reset). Otherwise
walk back and start the subchain at the latest link with seqno 1, or type `eldest`, or (only if both links are v1) an
eldest KID differing from the previous link's. (Also 6 hard-coded legacy reset links, `hardcodedResets`; ignore.)

Replay within the subchain, link by link (`:788-870`):
1. First link: `InsertEldestLink`: eldest KID must be in key family; mark it sibkey active. It is not placed in the
   Delegations map, so revoking the eldest link's SIG does not revoke the key (legacy quirk, `libkb/keyfamily.go:378-416`).
2. For links that delegate (eldest, sibkey, subkey), modify keys, are the last link, or carry revocations: verify the
   signature: signer `kid = body.key.kid` must currently be an ACTIVE SIBKEY (status uncancelled, `Sibkey==true`)
   (`VerifySigWithKeyFamily`, `libkb/chain_link.go:1293-1338`, `FindActiveSibkeyAtTime` `libkb/keyfamily.go:544-556`);
   then verify as in 4.3. (Simplest sound policy for us: verify EVERY unstubbed link.)
3. Delegating link: record key `kid` with role sibkey or subkey, `signingKid`=signer, `parent` for subkeys, bound to
   sigID (`ComputedKeyInfos.Delegate`, `libkb/keyfamily.go:640-682`). Status = uncancelled. Re-delegation of a revoked key
   makes it active again.
4. `per_user_key` link: store generation -> {sigKID, encKID, seqno, signed-by}, `generation >0`, kids non-nil
   (`DelegatePerUserKey`, `:684-704`). Verify its `reverse_sig` with the PUK signing key (4.6).
5. Reverse sig for `sibkey`: verify `body.sibkey.reverse_sig` with the NEW key (`VerifyReverseSig`, `libkb/id_table.go:1883-1920`):
   decode the NaclSigInfo, verify, extract its payload, canonicalise (sorted keys) the extracted JSON, and compare with the
   link JSON where the field at `body.sibkey.reverse_sig` is set to `null` then re-marshalled. Same for `per_user_key`
   (path `body.per_user_key.reverse_sig`). Recommended for soundness but the main security comes from the signer being a
   live sibkey; defer-able only if you accept that a compromised sibkey can add arbitrary KIDs (it can anyway).
6. Revocations in any link (`ckf.Revoke`, `libkb/keyfamily.go:706-841`): for each `kid` in `body.revoke.kid/kids`: mark
   that key Revoked (no cascade from sibkey to its subkeys; the revoke link lists every device KID). For each `sig_id` in
   `body.revoke.sig_id/sig_ids`: find the key delegated by that sigID and revoke it; a sigID that doesn't map to any key is
   silently ignored; one that maps to a link with no recorded delegation gives an error (`RevokeSig`, `:771-800`). Modern device
   revocation uses `kids` only (`RevokeKeysProof`, `libkb/kbsig.go:811-857`). Computing sigIDs is fiddly (4.7); v1 may handle only `kids` and
   FAIL CLOSED (treat user as unverifiable) if a `sig_ids` revoke is encountered that cannot be mapped.
7. Devices (`UpdateDevices`, `:1052-1088`): `body.device` in any link: map by `id`, merge fields (`status` etc.), and if `kid`
   is set map `KIDToDeviceID[kid]=id` (replacing the previous kid of that device). So both the device sibkey and its enc
   subkey map to the device id.
   A device is the paper key iff `type=="backup"`; its sibkey and enc subkey are found via `KIDToDeviceID`.

Final answers needed: `isActiveSibkey(sigKID)`, `isActiveSubkey(encKID)`, `deviceID(sigKID)`, device type/name, set of all
device enc KIDs (active and revoked; needed to authenticate PUK boxes, section 5.3), PUK generations.

### 4.6 Key families (summary)

- sibkey = signing key allowed to sign chain links (eldest key and device signing keys, plus PGP keys).
- subkey = encryption key (Curve25519) hanging off a sibkey (`parent_kid`), cannot sign.
- Revocation is per-KID status. Revoked keys remain valid for verifying historical links ("at time" checks ignore
  expiry and revocation-after-the-fact: during replay, status as of that point in the chain).
- PUK keys are NOT sibkeys/subkeys in the key family; they are tracked separately via `per_user_key` links.

### 4.7 SigIDs (needed only for `revoke.sig_ids` and for `sig_id` args when posting)

`sigIDBase = sha256(EncodePacketToBytes(NaclSigInfo{kid, payload, sig, sig_type=32, hash_type=10, detached=true}))`
(the full keybase packet, section 6.2). For v1 links the payload is `P`; for v2 links the payload is `outerBytes`
(`newSigInfo`, `libkb/chain_link_parse_2.go:~330-337`). `SigID = hex(sigIDBase) + "0f"` for user sigs
(`protocol/keybase1/extras.go:801-829`; v2 team sigs use `22`, v3 `38`). Legacy twist: links created by Go client <= 1.0.16 hash
the packet without its inner hash field (`sigid.ComputeSigBodyAndID`, `sigid/sigid.go:105-124`, table in `sigid/data.go`);
irrelevant unless an old chain has a sig_id revoke.

### 4.8 Merkle (implemented, see `merkle.md`)

`merkle/root` / `merkle/path` (`libkb/merkle_client.go:747,867`) give the signed (by Keybase's root key) tree root and the
user's leaf (eldest KID, public chain tail {seqno, linkID, sigID}). The byte-exact spec and how rustkeybase anchors
user loads in it are in `docs/protocol/merkle.md` (§3.2, §4.1).

---------------------------------------------------------------------------------------------------

## 5. Per-user keys (PUK)

### 5.1 Fetching (`libkb/per_user_key.go:550-570`)

`GET key/fetch_per_user_key_secrets?generation=<g>&device_id=<hex>` (session REQUIRED, NIST), `g` = the highest
generation we already hold (0 for none). Reply (`:531-548`):
```json
{"status":{...},"box":{"generation":N,"box":"<base64 packet>","receiver_kid":"<hex enc kid>"},"prevs":[{"ctext":"<b64>","generation":N-1}, ...]}
```
`box` is null/absent and `prevs` empty when we are up to date. `box.generation` is the LATEST generation
(`keybase1.PerUserKeyBox` json tags: `generation`, `box`, `receiver_kid`, `protocol/keybase1/kex2provisionee2.go:26-30`).
`prevs` hold every older generation `> g` (sorted descending by Go; each is a secretbox, 5.3). Unclear whether the server
returns generations <= g in `prevs`; Go handles only `box.generation > current`.

### 5.2 The box (`libkb/per_user_key.go:61-82`, `libkb/naclwrap.go:21-27`, `:562-600`, `:710-750`)

`box` = base64 (standard, padded) of the msgpack of a keybase packet (section 6.2) with tag 515 (`TagEncryption`), version 1,
body:
```go
type NaclEncryptionInfo struct {
	Ciphertext     []byte `codec:"ciphertext"`
	EncryptionType AlgoType `codec:"enc_type"`   // 0x21 = 33 (KIDNaclDH)
	Nonce          []byte `codec:"nonce"`        // 24 bytes
	Receiver       []byte `codec:"receiver_key"` // 35-byte binary KID of the receiving enc key
	Sender         []byte `codec:"sender_key"`   // 35-byte binary KID of the sending enc key
}
```
Plaintext = the 32-byte PUK seed. Crypto: classic NaCl `crypto_box` (X25519 + HSalsa20 + XSalsa20-Poly1305),
`box.Seal(msg, nonce, recipientPublic, senderPrivate)`; ciphertext = 16-byte tag || data (48 bytes for a 32-byte seed).
Decrypt with `box.Open(ct, nonce, senderPublic (from sender_key), ourPrivate)`. Checks Go makes on import
(`importPerUserKeyBox`, `:721-757`):
- `box.generation == the generation requested (the latest)`.
- `box.receiver_kid == our enc KID` (and the packet's `receiver_key` equals it).
- decrypted OK, 32 bytes.
- sender KID (from the packet) must be in the set of the user's ENCRYPTION subkeys, active or revoked
  (non-sibkey, non-PGP device keys; `newPerUserKeyChecker`, `:584-622`). Sender is a device enc key of any device
  (for the first PUK of an eldest device it is the device's own enc key; for paper keys it is the key of the device that created the paper key).
- derived public KIDs equal the sigchain's `per_user_key` link for that generation (`checkPublic`, `:624-648`).

### 5.3 Derivation from the seed (`libkb/per_user_key.go:25-56`, `libkb/naclwrap.go:673-690`, `libkb/constants.go:646-649`)

```
derive(seed, reason) = HMAC-SHA256(key = seed (32 bytes), msg = reason as UTF-8)       // 32 bytes
sigSecret  = derive(seed, "Derived-User-NaCl-EdDSA-1")        -> Ed25519 seed  -> PUK signing key; KID 0120..0a
encSecret  = derive(seed, "Derived-User-NaCl-DH-1")           -> Curve25519 secret -> PUK encryption key; KID 0121..0a
prevKey    = derive(seed, "Derived-User-NaCl-SecretBox-1")    -> secretbox key to seal the PREVIOUS generation's seed
```
Same construction for other uses (`Derived-User-NaCl-SecretBox-StellarBundle-1`, etc.) if needed later. Note the HMAC key is
the SEED and the message is the reason string (the opposite order is used by another helper, `DeriveSymmetricKey`, not here).
The Ed25519 key is made as in 2.2 (`ed25519.GenerateKey(reader(sigSecret))`) and the DH key via `box.GenerateKey(reader(encSecret))`
(`libkb/naclwrap.go:~490-560`).

### 5.4 Previous generations (`libkb/per_user_key.go:84-168`, walk in `importLocked` `:641-700`)

Each `prevs[i].ctext` (generation `n-1` sealed under generation `n`) is base64 (std) of a msgpack ARRAY of 3 (no map):
`[1 (version), nonce (24 bytes), sealed (48 bytes)]`. `sealed = XSalsa20-Poly1305 secretbox(seed_{n-1}; nonce; key = prevKey(seed_n))`.
Walk: `box` gives seed_L (latest) and its prevKey; for g = L-1 down to the first required: find `prev` with `generation == g`,
open with the current walk key -> seed_g; compute that seed's prevKey for the next step; check derived sig/enc KIDs against the
sigchain's `per_user_key` link for generation g. Version must be 1, nonce length 24, sealed length 48.
Generation numbering starts at 1; a keyring is the contiguous set 1..L.

### 5.5 Creating a PUK generation (later phase; for completeness)

Random 32-byte seed; link type `per_user_key` signed by a device sibkey, `body.per_user_key = {signing_kid, encryption_kid,
generation, reverse_sig}`, where `reverse_sig` is the PUK SIGNING key's NaclSigInfo over the same JSON with `reverse_sig: null`
(`libkb/kbsig.go:1018-1117`). Posted inside `sigs[]` with extra keys `public_keys:{signing,encryption}`, type `per_user_key`
and a `per_user_key` section with `boxes` (one per device enc key, sender = signing device's enc key), `generation`, and
`prev` (the secretbox of the old seed) when rolling (`AddPerUserKeyServerArg`, `libkb/delegatekeyaggregator.go:93-107`).
Out of scope for v1.

---------------------------------------------------------------------------------------------------

## 6. Shared encodings

### 6.1 msgpack (go-codec, `kbcrypto/kbpackets.go:161-165`, `msgpack/msgpack.go`)

`MsgpackHandle{WriteExt:true}`: `[]byte` -> `bin8/16/32`, string -> `str`, ints minimal width, nil slice -> `nil`. Structs are encoded as
msgpack MAPS keyed by the `codec:"..."` tag, keys SORTED lexicographically by codec name (go-codec sorts struct fields even without Canonical; declaration order only applies to `toarray`) unless tagged `toarray` (then ARRAYS, no keys). `omitempty`
drops zero fields. Fixed-size `[N]byte` arrays (e.g. `NaclSignature`) are written as `bin`; when DECODING accept both bin and array forms.
The Go decoder tolerates shorter arrays for `toarray` structs (missing trailing fields = zero).
`DecodePacketFromBytes` re-encodes and compares with the input ("fishy msgpack" error) (`kbcrypto/kbpackets.go:121-136`). A Rust decoder does not have to
replicate that, but anything you SEND should be byte-identical to what Go would produce.

### 6.2 Keybase packet and NaclSigInfo

```go
type keybasePacket struct {                       // msgpack MAP: keys in this order
	Body    Packetable         `codec:"body"`
	Hash    *keybasePacketHash `codec:"hash,omitempty"`   // {"type":8,"value":sha256(...)}
	Tag     PacketTag          `codec:"tag"`              // 514 sig, 515 encryption, 513 p3skb
	Version PacketVersion      `codec:"version"`         // 1
}
type NaclSigInfo struct {                         // body of a tag-514 packet (kbcrypto/nacl_sig_info.go:14-24)
	Kid      BinaryKID       `codec:"key"`                  // 35 bytes
	Payload  []byte          `codec:"payload,omitempty"`    // the signed message (attached) for sigchain/pdpka sigs
	Sig      NaclSignature   `codec:"sig"`                  // 64 bytes
	SigType  AlgoType        `codec:"sig_type"`             // 32
	HashType HashType        `codec:"hash_type"`            // 10 (PGP SHA512)
	Detached bool            `codec:"detached"`             // true
	Version  int             `codec:"version,omitempty"`    // 0 = omitted: v0/v1: sig over payload; 2: sig over prefix||0x00||payload
	Prefix   SignaturePrefix `codec:"prefix,omitempty"`     // only with version 2
}
```
Packet hash (`kbcrypto/kbpackets.go:174-243`): encode the packet with `hash = {type:8, value:<empty bin>}`, take `sha256` of those bytes,
put it as `hash.value`, encode again. The final wire form is the second encoding. The "armored" string is plain base64 (standard
alphabet, padding, no line breaks) of the packet msgpack (`armoredEncode`, `:231-243`; `DecodeArmoredNaclSigInfoPacket`).

Verification (`kbcrypto/nacl_sig_info.go:89-130`): Ed25519 (`crypto/ed25519.Verify`, which rejects non-canonical S); version 0/1 verifies `payload`
raw; version 2 requires a whitelisted prefix and verifies `prefix || 0x00 || payload`. Whitelist (`kbcrypto/signature_prefix.go:23-35`):
`Keybase-KBFS-1`, `Keybase-Sigchain-1`, `Keybase-Chat-Attachment-1`, `Keybase-Auth-NIST-1`, `Keybase-Chat-1`, `Keybase-Chat-2`,
`Keybase-Sigchain-3`, `Keybase-TeamStore-1`. All user sigchain links use version 0/1 (no prefix). `SigType`/`HashType` are fixed constants.

Where the sig STRING form appears: `reverse_sig` fields, the `sig` arg when posting links, pdpka values. Server-delivered sigchain links use the
decompressed form (4.3) so you can skip the packet for reading them.

---------------------------------------------------------------------------------------------------

## 7. Open questions / risks

1. NIST byte-exactness: RESOLVED live. A long-form NIST built as in 1.5 (minimal msgpack ints, `bin` byte strings, `nil`
   OldNISTHash) is accepted: `sesscheck` returns status 0 and `X-Keybase-Auth-NIST: verified`. A NIST signed by a key that is not
   on the user's chain gets status 202 `BAD_SESSION`. Clock tolerance is still unknown (the Go client tracks `Date` skew).
2. TLS: RESOLVED live. rustls (webpki) with a root store holding only `APICA` verifies `api-1.core.keybaseapi.com` (HTTP/2 offered by
   the server). No fallback to system roots is needed.
3. Without Merkle verification the eldest KID and chain tail are server-asserted (rollback/hiding of revocations possible). v1 should label this; plan the
   Merkle client (`merkle/root`, signature by Keybase's pinned Merkle root key; not analysed here).
4. PGP-signed links (accounts whose eldest key is PGP, or PGP proofs/`pgp_update` links) require OpenPGP signature parsing to extract the payload and verify
   (`importLinkFromServerPGP`, `libkb/chain_link_parse_2.go:605-645`). Out of scope; reject or mark unverifiable. Many old accounts have such links.
5. `revoke.sig_ids` requires SigID computation (4.7) with the legacy-hash quirk; v1 should fail closed on unmappable sig_id revokes.
6. Unknown link types and `ignore_if_unsupported`: Go treats unknown-but-ignorable types as no-ops (`libkb/chain_link_v2.go:516-585`); replicate to avoid breaking on new
   server features. Wallet/team/WoT link types need only hash-chain + signature checks.
7. Provisioning (3.3): RESOLVED live (F2): `device/update` is not needed for the device to work (we post it anyway, as Go), `merkle_root` is sent, `sig_id_short` is base64url of
   the first 27 bytes of the sig id; see the notes at the end of 3.3.
8. `key/fetch_per_user_key_secrets` semantics of `generation` (whether prevs <= that generation are filtered) are inferred from the client code only.
9. The user may be a "reset" account (eldest changed): the paper device may be on an older subchain; then it is not valid. The spec above follows Go and only trusts the
   current subchain.
10. sig/get with `c3=1` is what Go sends; the older non-compressed shape (`sig` field for NaCl links) is not handled by the Go importer, so do not omit `c3`.
11. Time: user-visible expiry (`expire_in`) of sigchain keys is ignored (always 0), but the Go client still reads `ctime`/`expire_in` and rejects missing fields
    (`expire_in` and `ctime` are required by `unpackPayloadJSON`, `libkb/chain_link.go:698-717`).
