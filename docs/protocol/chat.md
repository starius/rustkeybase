# Keybase CHAT protocol spec (client side, v1 scope)

> **Live findings (2026-12, M4):** plain type-0 calls to `chat.1.remote.*` (gzip-annotated) are
> accepted and answered uncompressed; `gregor.1.auth.authenticateSessionToken` with a long NIST is
> enough for `getInboxRemote`/`getThreadRemote`/`getMessagesRemote` (no `syncAll` needed); the chat
> server certificate (`CN=Keybase Chat Server`) is issued directly by **KBFSProdCA**. From the library
> source: the frame length is decoded into an int32 (> 0, <= 100 MiB); the body's first byte must be
> a fixarray marker `0x91..0x9f`; every message may carry one extra trailing element (RPC tags map);
> a compressed call's reply carries `bin(compress(msgpack(result)))`. The inbox lists only
> conversations we are a member of (a team channel never joined, e.g. `#random`, is absent).
> The first message of a conversation (TLFNAME) has a zero body `{messageType: 0}`; Go's
> `MessageBody.IsNil` skips the header/body type check for it.
>
> **Update:** the go-framed-msgpack-rpc source IS now available (nix-vendored) at `/home/user/src/kb-gomod/go-framed-msgpack-rpc/rpc` (protocol.go, message.go, codec.go, packetizer.go). Treat it as authoritative over the [from-memory] parts below. Notable: there is no separate compressed-response type; a response to a compressed call carries a compressed result.


Source of truth: `/home/user/src/keybase-client` (Go in `go/`, AVDL in `protocol/avdl`).
Citations are `path:line` relative to `/home/user/src/keybase-client/go` unless they start with `protocol/avdl` (relative to the repo root).

Confidence legend used below:
- **[verified]** read directly in the tree.
- **[from-memory]** the Go dependency `github.com/keybase/go-framed-msgpack-rpc` (go.mod pins `v0.0.0-20260106202536-6fa26d73bebe`) is NOT vendored in this tree and not on the box, so the byte-level framing below is from knowledge of that library plus the call sites in this tree. Validate against a live server / packet capture before relying on it.

---

## 1. Transport

### 1.1 Endpoint and TLS

- Production chat (gregord) URI: `fmprpc+tls://chat-1.core.keybaseapi.com:443` (`libkb/constants.go:53`). Staging: `fmprpc+tls://gregord.dev.keybase.io:4443` (`:52`). Devel: `fmprpc://localhost:9911` (no TLS) (`:51`). Overridable by env `KEYBASE_PUSH_SERVER_URI` (`libkb/env.go:966`).
- The scheme `fmprpc+tls` means: plain TCP to host:port, then TLS, then framed msgpack RPC directly on the TLS stream. There is **no application-level handshake, no magic bytes, no version negotiation**; the first bytes on the wire are the first RPC frame. `service/gregor.go:1559-1608` (`connectTLS`).
- Server certificate verification uses ONLY the bundled CA(s) as the root pool (not the system store): `rawCA := Env.GetBundledCA(uri.Host)` (`service/gregor.go:1567`), passed to `rpc.NewTLSConnectionWithDialable(rpc.NewFixedRemote(uri.HostPort), []byte(rawCA), ...)` (`:1586`). [verified for the CA choice; from-memory that the library builds `x509.CertPool` from the PEM and uses the URI host as `tls.Config.ServerName`.]
- CA selection by host (`libkb/ca.go:12-39`): host suffix `core.keybaseapi.com` (or `core.keybase.io`) => `APICA + KBFSProdCA` concatenated (both PEMs in one pool). Host suffix `dev.keybase.io` / `dev.keybaseapi.com` (staging) => `KBFSDevCA`. So for production chat the pool is **APICA + KBFSProdCA**. APICA is the same CA used for the HTTPS API (`api-1.core.keybaseapi.com`); KBFSProdCA is additional and is what makes `chat-1.core.keybaseapi.com` verify (it is unknown which of the two actually signs the chat server cert; trust both, as Go does).
- Dial timeout 10 s, handshake timeout 10 s, reconnect backoff constant 2 s (`service/gregor.go:1578-1582`, `GregorConnectionRetryInterval` `:35`). Per-request timeout wrapper 30 s (`GregorRequestTimeout` `:34`). `getInboxRemote` has a 20 min (1_200_000 ms) per-call timeout (`protocol/chat1/remote.go:2722`).
- Proxy support (`libkb.NewProxyDialable`) is irrelevant for a first version.

APICA (`libkb/ca.go:42-78`, sha256 fingerprint `30:20:77:FC:7A:D7:E3:0E:9F:78:A0:B9:37:9E:7D:0C:9E:C2:C3:71:41:79:D6:48:84:32:A6:77:B0:AE:AC:D3`, subject `C=US, ST=NY, L=New York, O=Keybase LLC, OU=Cert Authority, CN=keybase.io/emailAddress=ca@keybase.io`, notBefore 2023-12-31, notAfter year 6023):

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

KBFSProdCA (`libkb/ca.go:80-136`, sha256 fingerprint `2A:EA:04:B3:24:D8:80:47:F0:DE:18:A7:2B:EB:21:14:A8:FD:62:2E:7A:B6:C5:49:5E:12:D4:02:83:A8:E0:A9`, subject `DC=io, DC=kbfs.keybase, CN=Keybase KBFS CA prod`, notBefore 2017-09-26, notAfter year 7014; a stale source comment says "expires 11/7/2017", ignore it - openssl shows 7014). This differs from the API CA; it is **additionally required** for `*.core.keybaseapi.com`:

```
-----BEGIN CERTIFICATE-----
MIIFkjCCA3qgAwIBAgIRALpii0WkmMIt0pcl7fLxvogwDQYJKoZIhvcNAQELBQAw
UTESMBAGCgmSJomT8ixkARkWAmlvMRwwGgYKCZImiZPyLGQBGRYMa2Jmcy5rZXli
YXNlMR0wGwYDVQQDDBRLZXliYXNlIEtCRlMgQ0EgcHJvZDAgFw0xNzA5MjYxNzA3
NDJaGA83MDE0MDYwMjE3MDc0MlowUTESMBAGCgmSJomT8ixkARkWAmlvMRwwGgYK
CZImiZPyLGQBGRYMa2Jmcy5rZXliYXNlMR0wGwYDVQQDDBRLZXliYXNlIEtCRlMg
Q0EgcHJvZDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALtjrV8B+9ly
JjyMBX3m+9O8UbotvW9OQrPbQwVUY4LG8UJEeFETjtrZlYH4MZM7QhltBgxhnPlt
elCFxquCZTo8TScDzc6GdWZrvewDWjQTWRvxmNX++3dq5U9mbY8NqONoMoA9V4ZF
HL2xKrOITum0dSYjAzxfx5ofvdlmZ9MXTSDRu04lB0b0i2k3MnOfGQW7fxUA11lS
O5b3QrTvae20Pzhb5psjKUiaHDGMzulVO+Lz1gdsotahgxe/NCWiGjdS3OcjRbAV
BqNu7K/4xbxb580P1MOE+HSrziF3RDUSuryCzP8YMMqRXIf4rjaFYFrpazKbMoqG
pFZ//935i1lUopmIuaAkQjz/8Y11hYkdvSqVTHH0kyX7/kbEm+yIkLzn3VzoSJ5X
EL07XmHNY46LXBeDtIs3+Fdg0ISSMeHuSVYsm/TFK1VOrsToj8mbA0mF96laNMP6
d8OPWIVCbMN48MuZCT22gZCyAeHO57vXdd0Lg456WCcYcm3rQAHP0xoiHDLGxpoF
Yawl4dpj3qEdV1XJH0LQE450FVSrwfwL2FcH2+/6GVBhPEeJQgCECVbOwCbp/BPW
85Q7GntStVQQH89CqJnZEa1hglMwhaWCxVGfFDsPpM8GCh+BfXuSpQTlvOojo518
VRHxlMduI42VZMhnmHw7G4WorhhRC6inAgMBAAGjYzBhMA8GA1UdEwEB/wQFMAMB
Af8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBRQmQ3lv6fySPlfpNjyUKG3wzh9
5jAfBgNVHSMEGDAWgBRQmQ3lv6fySPlfpNjyUKG3wzh95jANBgkqhkiG9w0BAQsF
AAOCAgEAEoOPz2/LQJZQId69QR5nedpoWZ7d7ob0tkM0/+S5fIgQCCsC31417pRD
QxFuPPnYh5XaEcdzWq3ECGMZZfSsDmfgJSgPwCOwtK6rXshKK+W66PK2/OGQD3Jx
QuBzBN1ZGT6saXg1pjhY1gdYCXuYiszXoYjpJZnp+sKegRB5BujEn9a1dnBCjVM3
BzXBB9PI34yc1+OJ6RusZtMa9fNgNAKJdMSTkCzVEU9qh3MhkqD/xEneUsZmdSDk
skv6/B1fpes0ctZM/JV99FrKDqq7eWnAlsF0e6GdnWL5MNOW0UupPK8edcDjr9op
cULw/+/2Hp60r50L1WWIcYEjrVmGIMpybrX1eqNilpJSjgrhX0ZqtiHh03+DcxXw
kZHxDQZf1bn+WwMxy0nb6YNBwcBXZEePb4S5KKy4V0T10YEDv7oOMrF6wIy/MxtU
wXHjIp+cd+lZkMngsGYZQExt9dq2BVmAncUiXj4ZAGQjpgSjaEuFkKDxEnRU908n
s+ljmQv1mMwPJqVyR+VIcwmAzhDSK1bwRpKgPjhkB10fBbiqPVllPuU40lSWCGEA
JB1KvwsOTY92T/h43MIeXWD2q1yzLtNmXp434uTUiZZwu2rFUYJTwagGp+z7d8TO
Zdjxkm8d4rsrfgqIWXdOQejJwYm8+LpRiOcUNpA47JR5l+HQAMQ=
-----END CERTIFICATE-----
```

### 1.2 Framed msgpack-rpc wire format [from-memory]

Everything is msgpack (codec details in section 2).

**Frame**: `msgpack_uint(L) || body[L]` where `body` is exactly one msgpack value, an array. `L` is the byte length of `body`, encoded as an ordinary msgpack unsigned integer (positive fixint / uint8 / uint16 / uint32 ... smallest form, but accept any). Max frame length `rpc.DefaultMaxFrameLength` (call sites: `service/gregor.go:1591`; value is ~100 MiB in the library [from-memory]); reject larger.

**Message arrays** (first element is the message type, a small int):

| type | name | array |
|---|---|---|
| 0 | Call | `[0, seqid, method, args]` |
| 1 | Response | `[1, seqid, error, result]` |
| 2 | Notify | `[2, method, args]` |
| 3 | Cancel | `[3, seqid, method]` |
| 4 | CallCompressed | `[4, seqid, ctype, method, compressed_args_bin]` |

- `seqid`: integer, chosen by the caller, monotonically increasing from 0 or 1 per connection (any unique int works); the Response echoes it. Calls are multiplexed on one connection; responses can arrive out of order.
- `method`: string `"<namespace>.<method>"` where namespace is the AVDL `@namespace` + protocol name. Examples: `chat.1.remote.getInboxRemote` (`protocol/chat1/remote.go:2722`), `chat.1.remote.postRemote` (`:2742`), `gregor.1.incoming.ping` (`protocol/gregor1/incoming.go:328`), `gregor.1.auth.authenticateSessionToken` (`protocol/gregor1/auth.go:65`), `gregor.1.outgoing.broadcastMessage` (`protocol/gregor1/outgoing.go:49`). Method name = lower-camel as written in AVDL, except those marked `@lint("ignore")` that keep their literal case: `chat.1.remote.SetConversationStatus`, `chat.1.remote.GetUnreadUpdateFull`, `chat.1.remote.newConversationRemote2` (check the generated string in `protocol/chat1/remote.go` for each).
- `args` is **always a 1-element array containing one map** (the generated arg struct): Go calls `Cli.Call(ctx, name, []any{__arg}, &res, timeout)` (`protocol/chat1/remote.go:2722`). For no-arg methods the arg struct is empty: `gregor.1.incoming.ping` sends `[ {} ]` (empty msgpack map `0x80` inside a 1-array `0x91`) (`protocol/gregor1/incoming.go:328`).
- `error` in a Response: `nil` on success, otherwise a msgpack map matching `keybase1.Status {code:int, name:string, desc:string, fields:[{key,value}...]}` (`protocol/keybase1/common.go:48-53`). `result` is the result value (map for records, string for `ping`, nil/absent-ish for `void`). On error, `result` is nil.
- Server-initiated calls (push) arrive as type 0/4 frames on the same connection and the client must answer with a Response. For an uncompressed (type 0) call a `void` result is `[1, seqid, nil, nil]`; for a compressed (type 4) call the result must be the msgpack-encoded result (even `nil`) compressed with the incoming call's ctype, sent as bin. See 1.5.
- **Compression** [from-memory, lowest confidence area]: AVDL protocols are annotated `@compression_type("gzip")` (`protocol/avdl/chat1/remote.avdl:2`, `gregor1/incoming.avdl:2`, `outgoing.avdl:2`), so Go uses type-4 CallCompressed with gzip for most chat RPCs (`CallCompressed(..., rpc.CompressionGzip, ...)`, e.g. `protocol/chat1/remote.go:2722,2727,2742,2763`); `chat.1.remote.syncAll` uses `rpc.CompressionMsgpackzip` (`:2806`); `ping`, `authenticateSessionToken` and `remoteNotificationSuccessful` are uncompressed (`protocol/gregor1/incoming.go:328`, `auth.go:65`). In the library, ctype enum is None=0, Gzip=1, Msgpackzip=2 and the compressed payload is the gzip of the msgpack-encoded args array (resp: of the msgpack-encoded result), sent as a msgpack bin. **Recommendation: send plain type-0 Calls** (all handlers are registered by name regardless of compression; the server is expected to answer uncompressed to an uncompressed request) and implement decoding of type 4 (incoming compressed calls, e.g. pushes) and of compressed results in type-1 responses (a response to a compressed call carries a compressed result) defensively because the server's push `broadcastMessage` call and large responses may be compressed. Verify against live server on first connect; if plain calls are rejected, fall back to sending type 4.
- There is no protocol-level keepalive/heartbeat in the framing; see 1.4.

### 1.3 Authentication

There is no separate "login frame". After TCP+TLS connect the client makes an authenticating RPC; two options exist in the Go client:

1. `chat.1.remote.syncAll` (what `OnConnect` does, `service/gregor.go:812-826`) carries `uid`, `deviceID`, `session` token and returns `SyncAllResult.auth` (the `gregor1.AuthResult`) plus inbox/badge/notification state in one gzip-msgpack ("msgpackzip") response (`protocol/avdl/chat1/remote.avdl` `syncAll`). Arg fields (`protocol/chat1/remote.go:1727-1738`): `uid`(bytes16), `deviceID`(bytes16), `session`(string), `inboxVers`(uint64), `ctime`(int64 ms), `fresh`(bool), `protVers`(int; V1=1), `hostName`(string, the gregor URI host), `summarizeMaxMsgs`(bool), `participantsMode`(int; SKIP_TEAMS=1).
2. **Recommended for a minimal client**: `gregor.1.auth.authenticateSessionToken` with arg `{session: <token string>}`. Go uses it when no `syncAll` auth result is available (`service/gregor.go:1401-1405`). Result `gregor1.AuthResult {uid: bytes16, username: string, sid: string, isAdmin: bool}` (`protocol/gregor1/auth.go:12-17`). The client then checks `auth.uid == own uid bytes` (`service/gregor.go:1413-1417`) and stores `sid`. Failure (`Status.code == 202 SCBadSession`) means the token is rejected (`protocol/keybase1/constants.go:18`; Go sets "force session check" and regenerates the NIST).
   - Open: whether chat RPCs are rejected before this call is assumed, not verified (server source not available).

**Where the session token comes from: a NIST** ("Non-Interactive Session Token", `libkb/nist.go`), minted locally by signing with the device signing key; no HTTP login needed. `Env.GetUID/GetDeviceID` supply uid/deviceID. Algorithm (`libkb/nist.go:229-383`):

```
payload = msgpack ARRAY (codec ",toarray") of:
  [ Version=34 (int),                         // nistVersion, :40
    Mode=1 (int),                             // nistModeSignature
    Hostname="keybase.io" (string),           // libkb.CanonicalHost, constants.go:510 (NOT the gregor host)
    UID (bin 16),
    DeviceID (bin 16),                        // hex-decoded device id
    KID (bin 35: 0x01 0x20 || ed25519_pub[32] || 0x0a),   // device SIGNING key, BinaryKID
    Generated (int64, unix SECONDS),
    Lifetime (int64, seconds; 52h = 187200),
    SessionID (bin 16, random) ]
payloadPacked = msgpack(payload)
sig = ed25519_sign(devSignSecret, "Keybase-Auth-NIST-1" || 0x00 || payloadPacked)   // SignV2 prefix, kbcrypto/signature_prefix.go:15,
                                                                                    // kbcrypto/nacl_signing_key.go:96-113
long token bytes = msgpack ARRAY of:
  [ 34, 1, sig (bin 64),
    [ UID, DeviceID, Generated, Lifetime, SessionID, OldNISTHash ]   // nistPayloadShort, array; OldNISTHash = bin(19) or nil
  ]
session string = base64.StdEncoding(long token bytes)      // NISTToken.String(), nist.go:97 (nistClient => StdEncoding)
```

- The hostname/prefix in the signed payload are fixed ("keybase.io", "Keybase-Auth-NIST-1") even when talking to chat-1.core.keybaseapi.com.
- `Generated` uses the (server-consistent) clock; a skewed clock can make the server reject it (`nist.go:316-319`).
- Optimization (optional): after the server accepts the long token, Go sends a **short** token `msgpack[34, 2, sha256(long_token_bytes)[0:19]]` instead (`nist.go:96-111, 385-391`). The short form only works against a server that cached the long one; a fresh client should always send a long token. Lifetime 52 h, regenerate when < 26 h remain (`nist.go:34-36`); regenerate immediately after a bad-session error.
- msgpack details for this struct: Go `codec:",toarray"` => msgpack array, field order as listed; `[]byte` as bin; nil `[]byte` (first-ever NIST has no OldNISTHash) as msgpack nil (`0xc0`).

### 1.4 Keepalive and reconnect

- `gregor.1.incoming.ping` (no args, returns string, ignore content, empty or "pong" are both OK: `client/cmd_ping.go:97-100`) is sent every **10 s** (`GetGregorPingInterval`, `libkb/env.go:1006-1012`) with a **5 s** timeout (`GetGregorPingTimeout`, `:1014-1020`; `service/gregor.go:1528-1556, 1000-1040` `pingOnce`). If the ping times out or errors, the connection is torn down and re-established (`isReachable`/`Reconnect`, `:1380-1410`). Implement the same: 10 s interval, 5 s timeout, reconnect + re-auth on failure.
- Reconnect backoff constant 2 s. After every (re)connect: re-authenticate, then resync (re-fetch inbox with last known `InboxVers`, or just re-run getInboxRemote and re-pull threads of open conversations), because pushes missed while offline are not replayed to a fresh state (Go reconciles via `syncAll`'s `inboxVers`/`ctime`).

### 1.5 Push notifications (new message, inbox changes)

- Server pushes by *calling* the client over the same connection: `gregor.1.outgoing.broadcastMessage` with args `[ {m: Message} ]` (`protocol/gregor1/outgoing.go:12-14`). The client must register a server-side handler for namespace `gregor.1.outgoing` (Go: `srv.Register(gregor1.OutgoingProtocol(g))`, `service/gregor.go:790`) and reply with an empty-success Response. Because of `@compression_type("gzip")` the call may arrive as type 4 (gzip). No explicit "subscribe" call is needed; being authenticated is enough.
- `gregor1.Message` (`protocol/gregor1/common.go:290-293`): map with optional keys `oobm` (OutOfBandMessage) and `ibm` (InBandMessage); exactly one is set. Chat uses OOBMs: `OutOfBandMessage {uid: bin16, system: string, body: bin}` (`common.go:254-258`; field keys `uid`, `system`, `body`). `body` is itself a **msgpack-encoded** payload (decode the bytes as msgpack).
- Dispatch on `system` (`chat/push.go:1362-1385`, `chat/types/types.go:27-37`): `chat.activity`, `chat.typing`, `chat.membershipUpdate`, `chat.tlffinalize`, `chat.tlfresolve`, `chat.kbfsupgrade`, `chat.convretention`, `chat.teamretention`, `chat.convsettings`, `chat.subteamrename`, `chat.conversationsupdate`. For v1 only `chat.activity` matters (ignore others, but still answer the call). rustkeybase also acts on `chat.convretention`/`chat.teamretention` (retention policy changes, ephemeral.md §5.1).
- `chat.activity` body: first decode into `GenericPayload {Action:string, inboxVers:uint64, convID:bytes, topicType:int, unreadUpdate:UnreadUpdate?}` (`chat/push.go:519-541`; AVDL `protocol/avdl/chat1/gregor.avdl:7-14`; note the key is capital `Action`), then branch on `Action` (`chat/types/types.go:19-25`): `newConversation`, `newMessage`, `readMessage`, `setStatus`, `setAppNotificationSettings`, `teamType`, `expunge`. Re-decode the same bytes into the specific payload:

```
NewMessagePayload (protocol/chat1/gregor.go:60-69):
  Action:string("newMessage"), convID:bytes, message:MessageBoxed, inboxVers:uint64, topicType:int,
  unreadUpdate:UnreadUpdate? (omitempty), untrustedTeamRole:int, maxMsgs:[MessageSummary]
ReadMessagePayload: Action, convID, msgID:uint, inboxVers, topicType, unreadUpdate?
SetStatusPayload:   Action, convID, status:int, inboxVers, topicType, unreadUpdate?
NewConversationPayload: Action, convID, inboxVers, topicType, unreadUpdate?   (then fetch via getInboxRemote with query.convIDs=[convID])
```
- `message` is a `MessageBoxed` **with** `serverHeader` set; unbox per section 4.
- **Ordering**: updates carry `inboxVers`; Go processes them strictly in `inboxVers` order per uid (`g.orderer.WaitForTurn`, `chat/push.go:541-547`). If `inboxVers` skips ahead of (last_seen+1) you missed something: refetch via `getInboxRemote`/`getThreadRemote`. Minimal client: on every `newMessage`, unbox it and, if the conversation's local state has a gap (message id > last+1) pull the thread.
- Typing indicators use `chat.typing` (ignore).

---

## 2. msgpack encoding of protocol structs (Go `go-codec`)

All structs are generated from AVDL (`protocol/**/*.go`). Codec handle: `codec.MsgpackHandle{WriteExt: true}` (`chat/boxer.go:2183-2197`, `kbcrypto/kbpackets.go:161-165`; the RPC library uses the same `WriteExt=true` handle [from-memory]).

Rules (all [verified] from generated code unless noted):

1. **Records = msgpack maps with string keys.** Key = the `codec:"..."` tag, not the Go/AVDL field name when they differ. Most keys equal the lowerCamel AVDL name (`conversationID`, `messageBoxed`). Keys overridden by AVDL `@mpackkey` are short: e.g. `MessageServerHeader.ReactionIDs => "r"`, `.UnfurlIDs => "u"`, `.Now => "n"`, `.Rtime => "rt"`; `MessageClientHeader.EphemeralMetadata => "em"`, `.PairwiseMacs => "pm"`, `.BotUID => "b"`, `.TxID => "t"`; `MsgEphemeralMetadata {l, g, u}`; `MessageReaction {m, b, t, e}`; `ConversationMetadata.IsDefaultConv => "d"`; `ConversationReaderInfo.LastSendTime => "l"`, `.Journeycard => "jc"`; `Conversation.ConvSettings => "cs"`; `ConversationSettings.MinWriterRoleInfo => "mwr"`. gregor1 and `GenericPayload` have special key casing (`Action`, `uid`, `system`, `body`, `oobm`, `ibm`, `m`). The exact key for every struct below is listed in section 3 and 5; copy from there.
2. **Field order**: Go encodes map keys sorted lexicographically by codec name; declaration order applies to `toarray` only. Decoders must not depend on order. For *signed* structures (header plaintext) only the bytes that were signed matter (see 4); you never need to re-encode except for legacy MBv1.
3. **Unknown keys**: Go ignores them. Rust: do NOT use `deny_unknown_fields`. Missing keys decode to zero value; Rust: `#[serde(default)]` on every field.
4. **Optional fields (`union { null, T }` in AVDL)** = Go pointer with `omitempty`: when nil the key is **omitted entirely** (not nil-valued). Rust: `Option<T>` + `#[serde(default, skip_serializing_if = "Option::is_none")]`. Be prepared to also receive an explicit nil (`0xc0`).
5. **Non-optional slices/maps/byte-arrays that are nil in Go are encoded as msgpack nil (`0xc0`)**, not as empty arrays (no `omitempty`). So an absent `prev`, `deletes`, `pm`, `maxMsgs`, `payments`, `emojis`, etc. arrives as `nil`. Rust: deserialize arrays/maps/bytes with a `nil_as_default` helper (treat `nil` as empty); when SENDING you may send empty arrays/maps (Go decodes either), but sending `nil` for these fields is the most Go-compatible (`MessageClientHeader.deletes/prev/pm`).
6. **Byte arrays** (`bytes`, `typedef bytes` such as UID, DeviceID, ConversationID, TLFID, TopicID, OutboxID, Hash, TopicNameState, KID-as-binary): msgpack **bin** (`0xc4/c5/c6`) when encoding (WriteExt=true). Decode both bin and str/raw into bytes. Use `serde_bytes`. Exception: `keybase1.KID` is a **string** (hex) (`protocol/keybase1/common.go:104`), used as the key type of `pairwiseMacs`; `keybase1.BinaryKID` is bytes.
7. **Strings**: msgpack str (new spec: str8 `0xd9` is used for 32..255 bytes with WriteExt). Accept fixstr/str8/16/32 and (old) raw.
8. **Integers**: Go encodes in smallest msgpack int (uint for non-negative). `MessageID` = Go `uint` (decode as u64; AVDL `uint`), `InboxVers`/`ConversationVers`/`LocalConversationVers` = u64, `gregor1.Time` = **int64 milliseconds since epoch**, `gregor1.DurationSec` = int64 seconds, `int` = i64, `bool` = bool. Decode any msgpack int width into i64/u64.
9. **Enums** are encoded as plain **integers** (the numeric value from the AVDL `NAME_n`), never strings. (`MessageType`, `TopicType`, `ConversationMembersType`, `MessageBoxedVersion`, ...). Unknown values must not fail decoding (keep raw i64).
10. **Unions ("variant ... switch")** = a single map with the **discriminant key** plus ONE optional payload key named after the (lowercased) case, e.g. `MessageBody`: `{"messageType": 1, "text": {...}}` (`protocol/chat1/local.go:1213-1232`); `HeaderPlaintext`: `{"version": 1, "v1": {...}}` (`:2154-2166`); `BodyPlaintext`: `{"version":1,"v1":{...}}`; `InboxView`: `{"rtype": 1, "full": {...}}` (`protocol/chat1/common.go:1745-1748`); `RetentionPolicy`: `{"typ":N, "retain"|"expire"|"inherit"|"ephemeral": {...}}`; `MessageSystem`: `{"systemType": N, "addedtoteam": {...}, ...}`; `SyncAllNotificationRes {typ, state|incremental}`. Case keys are the AVDL case name lowercased (`attachmentuploaded`, `deletehistory`, `sendpayment`...). A `void` case (e.g. `InboxView.VERSIONHIT`) has only the discriminant key. For `HeaderPlaintext` cases V2..V10 and `BodyPlaintext` V3..V10 (`...Unsupported {mi: {crit: bool}}`) see section 4.
11. **Maps**: msgpack map with the key type's encoding (`map<string,...>` string keys; `map<DeviceType,int>` int keys; `map<KID,bytes>` hex-string keys).
12. **Empty records** (`MessageLeave {}`, `RpRetain {}`, `PingArg {}`) = empty map `0x80`.
13. `msgpack ext` types are not used by these protocols. `double` = float64.

---

## 3. Remote RPCs needed for v1

Namespace `chat.1.remote` (`protocol/avdl/chat1/remote.avdl`; structs in `protocol/chat1/remote.go`, `common.go`, `local.go`). All results end with an optional `rateLimit` (key `rateLimit`, omitempty): ignore it. All args are wrapped as described in 1.2.

Shared primitives: `UID`=bin16 (16 bytes; last byte `0x00` or `0x19`), `DeviceID`=bin16 (last byte `0x00` or `0x18`), `ConversationID`=bin (32 bytes: sha256(triple)[2:] prefixed by 2 shard bytes), `TLFID`=bin16 (for team convs this is the **team ID** bytes; `chat1.TeamIDToTLFID` = hex decode, `protocol/chat1/extras.go:2110`), `TopicID`=bin16 (random, last byte `ChatTopicIDSuffix`), `OutboxID`=bin (8 random bytes, `chat/storage/outbox.go:68`), `Hash`=bin (32), `MessageID`=uint.

### 3.1 getInboxRemote

`chat.1.remote.getInboxRemote` (`remote.avdl`; Go `protocol/chat1/remote.go:2721`)

```
GetInboxRemoteArg { vers: u64 (InboxVers; 0 => always return full view),
                    query: GetInboxQuery?, pagination: Pagination? }          // remote.go:1635
GetInboxRemoteRes { inbox: InboxView, rateLimit?: RateLimit }                 // remote.go:112
InboxView  { rtype: int (0 VERSIONHIT, 1 FULL), full?: InboxViewFull }
InboxViewFull { vers: u64, conversations: [Conversation], pagination?: Pagination }   // common.go:1715
```
`GetInboxQuery` (`protocol/chat1/common.go:672-693`), all keys: `convID?`(bin), `topicType?`(int), `tlfID?`(bin), `tlfVisibility?`(int: 0 ANY,1 PUBLIC,2 PRIVATE), `before?`(i64 ms), `after?`(i64 ms), `oneChatTypePerTLF?`(bool), `topicName?`(string, local only), `status`([int] ConversationStatus; empty => unfiled+favorite), `memberStatus`([int]; empty => active, preview, reset), `existences`([int]; empty=>active), `membersTypes`([int]; empty => any), `convIDs`([bin]), `unreadOnly`,`readOnly`,`computeActiveList`,`summarizeMaxMsgs`(bool), `participantsMode`(int 0 ALL, 1 SKIP_TEAMS), `skipBgLoads`,`allowUnseenQuery`(bool).

The official GUI explicitly selects unfiled, favorite and muted conversations in `go/chat/uiinboxloader.go:448-465`; `go/chat/inboxsource.go:155` carries that status selection into the remote query, which is sent at `1008-1010` (verified at Keybase client commit `1b25959bc055068074a0b40f33f97577905f8408`). The empty-status protocol default above must not be used to retain muted conversations. Go's `VisibleChatConversationStatuses()` in `go/chat/utils/utils.go:427-435` describes displayed rows and excludes hidden, blocked and reported chats. Remote inbox fetches set `vers` to 0 and use `participantsMode: SKIP_TEAMS` through `setDefaultParticipantMode` (`go/chat/inboxsource.go:225-231, 1008-1010`).

Our minimal v1 synchronization query is `{topicType: 1 (CHAT), summarizeMaxMsgs: true, computeActiveList: true, status: [0, 1, 2, 4]}`. It also retains hidden memberships and their local drafts, matching the search-status set in `go/chat/inboxsource.go:558-563`. The GUI still filters hidden rows unless searching. Blocked and reported chats remain excluded. Membership-status selection is independent. Use pagination `{num: 100}` for follow-up pages, passing back the server `pagination.next` bytes as `next` (cursor is opaque; server encodes `{M: mtime, C: convID}`, `chat/pager/pager.go:11-15`; `last` true on the final page).

`Conversation` (`protocol/chat1/common.go:1090-1101`) keys: `metadata:ConversationMetadata`, `readerInfo?`, `notifications?`, `maxMsgs:[MessageBoxed]` (empty when summarizeMaxMsgs), `maxMsgSummaries:[MessageSummary]`, `creatorInfo?`, `pinnedMsg?`(uint), `expunge:{upto:uint,basis:uint}`, `convRetention?`, `teamRetention?`, `cs?`.

`ConversationMetadata` (`common.go:870-886`): `idTriple:{tlfid:bin, topicType:int, topicID:bin}`, `conversationID:bin`, `visibility:int`, `status:int`, `membersType:int (0 KBFS,1 TEAM,2 IMPTEAMNATIVE,3 IMPTEAMUPGRADE)`, `teamType:int (0 NONE,1 SIMPLE,2 COMPLEX)`, `existence:int`, `version:u64`, `localVersion:u64`, `finalizeInfo?`, `supersedes:[ConversationMetadata]`, `supersededBy:[...]`, `activeList:[UID]`, `allList:[UID]`, `resetList:[UID]`, `d:bool`.

`ConversationReaderInfo` (`common.go:1000-1008`): `mtime:i64`, `readMsgid:uint`, `maxMsgid:uint`, `status:int (0 ACTIVE,1 REMOVED,2 LEFT,3 PREVIEW,4 RESET,5 NEVER_JOINED)`, `untrustedTeamRole:int (0 NONE,1 READER,2 WRITER,3 ADMIN,4 OWNER,5 BOT,6 RESTRICTEDBOT)`, `l:i64`, `jc?`. Unread = `maxMsgid > readMsgid` (computing exact visible unread count needs visible-type max, see `maxVisibleMsgIDFromSummaries` `protocol/chat1/extras.go:1572`).

`MessageSummary` (`common.go:1182`): `msgID:uint, messageType:int, tlfName:string, tlfPublic:bool, ctime:i64`.

**How the client derives display info** (`chat/localizer.go:770-900`): if `maxMsgs` is empty (summarized), fetch the max messages by ID: the latest snippet-type summary (TEXT/ATTACHMENT/... see `SnippetChatMessageTypes`), plus the max `METADATA` (channel topic name = `body.metadata.conversationTitle`), `HEADLINE`, `PIN`, and `TLFNAME` (only for KBFS/IMPTEAMUPGRADE or when nothing else exists) via `getMessagesRemote` (3.3) then unbox. Conversation display name = `tlfName` taken from the highest-ID valid max message's *signed* `clientHeader.tlfName` (team name for TEAM; "alice,bob" for implicit teams); channel = `#<topicName>`.

### 3.2 getThreadRemote

`chat.1.remote.getThreadRemote` (`protocol/chat1/remote.go:2726`)

```
GetThreadRemoteArg { conversationID: bin, reason: int (GetThreadReason; 0 GENERAL, 2 FOREGROUND),
                     query: GetThreadQuery?, pagination: Pagination? }        // remote.go:1641
GetThreadRemoteRes { thread: ThreadViewBoxed, membersType: int, visibility: int, rateLimit? }   // remote.go:158
ThreadViewBoxed { messages: [MessageBoxed], pagination?: Pagination }          // remote.go:84
Pagination { next?: bin, previous?: bin, num: int, last?: bool, forceFirstPage?: bool }   // common.go:602
GetThreadQuery { markAsRead: bool, messageTypes: [int], disableResolveSupersedes: bool,
                 enableDeletePlaceholders: bool, disablePostProcessThread: bool,
                 before?: i64, after?: i64, messageIDControl?: {pivot?: uint, mode: int(0 OLDER,1 NEWER,2 CENTERED,3 UNREADLINE), num: int} }   // local.go:3918,3898
```
- Messages come **newest first**. First page: `pagination = {num: N}` (Go loaders use 50 for prev-pointer pulls and 300 for full pulls: `chat/sender.go:47`, `chat/convsource.go:265`). To go older: copy `resp.pagination.next` into `req.pagination.next` (keep `num`), stop when `resp.pagination.last` is true (`chat/convsource.go:280-283`). `previous` pages toward newer messages. The cursor is opaque to the client (server-defined; Go's local cache decodes it as a msgpack message ID, `chat/storage/storage.go:1017`, do not rely on that).
- `query.messageTypes = []` means all types. Set `markAsRead=false` and call `markAsRead` (3.5) explicitly. `disableResolveSupersedes` etc. are local-only flags (the server does not apply edits for you; clients apply them, section 6).
- A `MessageBoxed` returned here may have an empty `bodyCiphertext.e` (deleted/expunged body) and `serverHeader.supersededBy`/`r`/`u` set.
- Visibility/membersType returned in the response are needed to pick the key source when the conversation is not in your inbox cache (public chats: `visibility==1`).

### 3.3 getMessagesRemote

`chat.1.remote.getMessagesRemote` (`remote.go:1681`)
```
GetMessagesRemoteArg { conversationID: bin, threadReason?: int, messageIDs: [uint] }
GetMessagesRemoteRes { msgs: [MessageBoxed], membersType: int, visibility: int, rateLimit? }   // remote.go:236
```
Used to fetch specific messages (max-message summaries, superseders referenced by `serverHeader.supersededBy`, reactions `r`).

### 3.4 postRemote

`chat.1.remote.postRemote` (`remote.go:2741`)
```
PostRemoteArg { conversationID: bin,
                messageBoxed: MessageBoxed,                   // serverHeader omitted
                atMentions: [UID],                            // may be nil
                channelMention: int (0 NONE, 1 ALL, 2 HERE),
                topicNameState?: bin,                         // only for METADATA (topic name changes)
                joinMentionsAs?: int (ConversationMemberStatus) }    // remote.go:1659
PostRemoteRes { msgHeader: MessageServerHeader, rateLimit? }         // remote.go:198
MessageServerHeader { messageID:uint, supersededBy:uint, r:[uint], u:[uint], replies:[uint], ctime:i64, n:i64, rt?:i64 }   // common.go:1244
```
- `messageBoxed` as built in 4.6: `{version:2, clientHeader:{...}, headerCiphertext:{v,e,n}, bodyCiphertext:{v,e,n}, verifyKey, keyGeneration}`; `serverHeader` MUST be omitted (`boxV2orV3orV4` returns `ServerHeader: nil`, `chat/boxer.go:1880-1888`).
- The server needs from `clientHeader` (plaintext): `conv` triple, `tlfName`, `tlfPublic`, `messageType`, `supersedes`, `deletes`, `prev`, `deleteHistory`, `sender`, `senderDevice`, `outboxID`, `outboxInfo`, `em`, `pm`, `b`, `merkleRoot` (`protocol/avdl/chat1/common.avdl` `MessageClientHeader` comments: "server needs it for sender uid, device id"). These unsigned hints (`supersedes`, `deletes`, `deleteHistory`) drive server-side effects (`supersededBy`, expunge); they are not covered by the signature, so the signed body repeats the target IDs (see 6).
- `atMentions`/`channelMention` drive notification/badging only; for text with no mentions send `[]` and `0`.
- Errors worth handling (`protocol/keybase1/constants.go:131-152`, `Status.code`): 2518 `ChatStalePreviousState` (rebuild topicNameState/prev and retry), 2515 `ChatDuplicateMessage` (same outboxID already posted: treat as success, refetch), 2504 `ChatNotInConv`, 2517 `ChatNotInTeam`, 2519 ephemeral policy violation, 2501 rate limit, 2505 bad message, 2502 conv exists, 2510 collision.
- `MessageBoxed` itself (`protocol/chat1/remote.go:16-24`): keys `version:int`, `serverHeader?`, `clientHeader`, `headerCiphertext:SealedData{v,e,n}`, `bodyCiphertext:EncryptedData{v,e,n}`, `verifyKey:bin`, `keyGeneration:int`.
- `MessageClientHeader` (`protocol/chat1/common.go:1364-1383`) keys, in order: `conv`, `tlfName`, `tlfPublic`, `messageType`, `supersedes`(uint), `kbfsCryptKeysUsed?`(bool), `deletes`([uint]), `prev`([{id:uint,hash:bin}]), `deleteHistory?`({upto:uint}), `sender`(bin16), `senderDevice`(bin16), `merkleRoot?`({seqno:i64,hash:bin}), `outboxID?`, `outboxInfo?`({prev:uint,composeTime:i64}), `em?`({l:i64, g:i64, u?:string}), `pm`(map<hexKID,bin>), `b?`(bin16), `t?`(string).

### 3.5 markAsRead

`chat.1.remote.markAsRead` (`remote.go:2762`): `MarkAsReadArg { conversationID: bin, msgID: uint, forceUnread: bool }` (`remote.go:1687`) => `MarkAsReadRes { rateLimit? }`. Official client calls this with the max visible message ID the user has seen (`chat/convsource.go` "mark as read" path; `forceUnread=false`). Other devices get a `readMessage` push.

### 3.6 Unread / badge sync

- Unread counts come inside pushes (`unreadUpdate?: UnreadUpdate {convID:bin, unreadMessages:int, unreadNotifyingMessages: map<devtype int,int>, UnreadMessages:int (compat, capital U), diff:bool}`, `protocol/chat1/gregor.go:242-247`) and from `chat.1.remote.GetUnreadUpdateFull` (`@lint("ignore")` so the exact method string is `chat.1.remote.GetUnreadUpdateFull`; arg `{inboxVers:u64}`; result `UnreadUpdateFull {ignore:bool, inboxVers:u64, inboxSyncStatus:int, updates:[UnreadUpdate]}`, `remote.go:381-385`). Simple alternative for v1: compute unread = `readerInfo.maxMsgid > readerInfo.readMsgid` per conversation from `getInboxRemote`.
- `InboxVers` is a per-user monotonic inbox version; `getInboxVersion(uid)` (`remote.go:1713`) returns it. Cached inbox is valid iff versions match; `getInboxRemote(vers=cached)` returns `rtype=VERSIONHIT(0)` (no body) if nothing changed.

### 3.7 Creating / finding conversations (implemented for 1:1 and group chats: `chat::find_conversations`, `chat::new_conversation`, `impteam::open_or_create`)

- Existing 1:1 / group conversation with a set of users = an **implicit team** (`membersType=2 IMPTEAMNATIVE`, `tlfName` like `alice,bob`). Finding: `getInboxRemote` with `query{tlfID: <team id bytes>, topicType:1, membersTypes:[2]}`. Creating requires: (1) create/lookup the implicit team through the team API (outside chat; `chat/teams.go` `ImplicitTeamsNameInfoSource.LookupID`), giving the TLF/team ID and canonical name; (2) build `ConversationIDTriple{tlfid: teamID bytes, topicType: 1, topicID: 16 random bytes with last byte = ChatTopicIDSuffix}` (`chat/utils/utils.go:262-268`); (3) box a first message: `METADATA` with `ConversationMetadata{conversationTitle}` if a topic name is set (always for `TEAM` members type; default topic `general`), else `TLFNAME` with an empty body (`chat/helper.go:1371-1412`); (4) call `chat.1.remote.newConversationRemote2`:
```
NewConversationRemote2Arg { idTriple, TLFMessage: MessageBoxed, membersType: int,
   topicNameState?: bin, memberSourceConv?: bin, retentionPolicy?: RetentionPolicy }     // remote.go:1672  (key is literally "TLFMessage")
NewConversationRemoteRes { convID: bin, createdComplexTeam: bool, rateLimit? }
```
  Retry/handle: 2518 stale state (retry), 2502 `ChatConvExists` (result carries existing convID; for non-team chat reuse it), 2510 collision (new topicID and retry). Conversation ID = `sha256(tlfid || topicID || ascii(decimal topicType))` with first 2 bytes replaced by server shard bytes (`protocol/chat1/extras.go:1293-1317`).
- Joining/leaving: `joinConversation`/`leaveConversation`/`previewConversation` take `{convID}`; after join the client posts a `JOIN` message (`chat/helper.go:758-855`).

### 3.8 Team channels and conversation status (implemented: `crates/kbcore/src/channels.rs`)

- **List a team's channels**: `chat.1.remote.getTLFConversations{tlfID, topicType:1, summarizeMaxMsgs:false}` → `{conversations:[Conversation]}` including channels we are not in (their `readerInfo` says `status`: ACTIVE 0, REMOVED 1, LEFT 2, PREVIEW 3, RESET 4, NEVER_JOINED 5). Names and descriptions come from unboxing the newest `METADATA` and `HEADLINE` messages (`maxMsgSummaries`).
- **Create a channel** (`chat/helper.go` `NewConversation` for `TEAM`): topic name 1–20 of `[0-9a-zA-Z_-]` (a leading `#` stripped), unique in the team; first message `METADATA{conversationTitle}`; `newConversationRemote2` with `membersType: 1` and `topicNameState` = `sha256(msgpack{pairs:[{convID: bin, msgID}]})` over every team conversation's newest METADATA, sorted by convID. Retry with a fresh state on 2518 (stale), 2510 (collision), and on 2502 (exists) for team chats. Each attempt re-lists the channels, verifies every name (failing closed) for the duplicate check and computes the state from that same listing. The returned `convID` must derive from our own triple (`sha256(tlfid||topicID||"1")[2:]`). Then a `JOIN` message in the new channel, optionally a `HEADLINE` (description, max 280), and the `NEWCHANNEL` system message (`systemType 9 {creator, nameAtCreation, convID, convIDs}`) in `#general`.
- **Join**: `joinConversation{convID}` then post `JOIN` (`{"messageType":9,"join":{}}`). **Leave**: as an active member post `LEAVE` (the server applies it); otherwise `leaveConversation{convID}`. `#general` cannot be left.
- **Status**: `SetConversationStatus{conversationID, status}` (capital S; UNFILED 0, IGNORED 2 = hidden, MUTED 4). Hidden conversations come back when a new message arrives; the inbox hides them, and the inbox drops conversations whose member status is LEFT/REMOVED.
- System messages (`MessageSystem`): all ten types (0–9) are rendered with the wording of Go's `MessageSystem.String()` (`chat1/extras.go`), including `humanizeDuration` for retention policies (`crates/kbcore/src/chat/system.rs`).

### 3.9 Per-conversation notification settings

Implemented in `crates/kbcore/src/chat/notifications.rs` and `client/notifications.rs`.
Verified against keybase/client commit `c0489b55f880fc64bf59108a996a359071d57b8b`:
[`ConversationNotificationInfo` and `Conversation`](https://github.com/keybase/client/blob/c0489b55f880fc64bf59108a996a359071d57b8b/go/protocol/chat1/common.go),
[`setAppNotificationSettings`](https://github.com/keybase/client/blob/c0489b55f880fc64bf59108a996a359071d57b8b/go/protocol/chat1/remote.go),
[`SetAppNotificationSettingsLocal`](https://github.com/keybase/client/blob/c0489b55f880fc64bf59108a996a359071d57b8b/go/chat/server.go),
and the GUI's [`parseNotificationSettings`](https://github.com/keybase/client/blob/c0489b55f880fc64bf59108a996a359071d57b8b/shared/constants/chat/meta.tsx).

- Read the inbox conversation's **top-level** `notifications` field, shaped as `{channelWide: bool, settings: {deviceType: {kind: bool}}}`. Map keys are numeric enums: device DESKTOP=0, MOBILE=1; kind GENERIC=0, ATMENTION=1. Each device has independent Any activity / Only when @mentioned / Never choices. GENERIC true takes precedence; otherwise ATMENTION true means mentions; otherwise Never. Missing fields mean Never and `channelWide=false`, matching the official GUI.
- Write **`chat.1.remote.setAppNotificationSettings`** (lowercase s), arg `{convID: bin32, settings: {channelWide, settings}}`, including both true and false values for both kinds and devices. Any activity sends `(GENERIC=true, ATMENTION=false)`, mentions sends `(false,true)`, Never sends `(false,false)`. `channelWide=true` allows @here/@channel/@everyone in mentions mode; the GUI's “Ignore @here and @channel” checkbox reverses it.
- Mute remains the separate MUTED conversation status and takes precedence. Saving these settings never changes mute. After one explicit settings write, re-fetch the conversation and publish its fresh summary. `chat.activity` action `setAppNotificationSettings` from another device triggers the same existing conversation refresh path; never apply settings or mention claims directly from an incoming push.
- Local notification filtering uses authenticated text parsed by the existing `ParseAtMentionedItems` equivalent (excluding code and email addresses), or a reply whose verified parent is authored by us. Notification privacy, mute, verification and unread checks still apply separately.

---

## 4. Message boxing and unboxing (`chat/boxer.go`)

### 4.1 Versions (`MessageBoxedVersion`, `protocol/avdl/chat1/remote.avdl:47-70`)

| value | name | header | body | signature |
|---|---|---|---|---|
| 0 | VNONE | = V1 (field absent in old messages) | | |
| 1 | V1 | secretbox(HeaderPlaintext) | secretbox(BodyPlaintext) | detached sig **inside** header (`headerSignature`), prefix `Keybase-Chat-1` |
| 2 | **V2** (CURRENT, used for sending) | signencrypt(HeaderPlaintext) | secretbox(BodyPlaintext) | signature chunk inside signencrypt, prefix `Keybase-Chat-2` |
| 3 | V3 | as V2; message MAY be exploding (body uses ephemeral key) | | same |
| 4 | V4 | as V3; if pairwise MACs present then `verifyKey` is a dummy key | | same |

`const CurrentMessageBoxedVersion = chat1.MessageBoxedVersion_V2` (`chat/boxer.go:42`); `GetBoxedVersion` (`:1564-1575`) returns it. A non-ephemeral message is sent as **V2**; exploding => V3; exploding with pairwise MACs => V4 (`GetEncryptionInfo`, `:1484-1562`). Anything else => permanent unbox error (`:489-515`). Unbox must accept 0,1,2,3,4.

### 4.2 Keys

- Base key `K` (32 bytes) + `keyGeneration` (`MessageBoxed.keyGeneration`):
  - TEAM (1), IMPTEAMNATIVE (2) and IMPTEAMUPGRADE (3, when `kbfsCryptKeysUsed == false`) private conversations: the **team's CHAT application key** at that generation (`team.ChatKeyAtGeneration`, via Fast Team Loader `getKeyViaFTL`: `chat/teams.go:93-151, 377-427, 715-790`). For sending: the latest generation (`NeedLatestKey`); for decrypting: `keyGeneration` from the message (`KeyGenerationsNeeded`). The application key is derived from the per-team key seed (PTK) as (`teams/appkeys.go:123-160`, `teams/keys.go:386-393`):
    ```
    mask      = ReaderKeyMask for (application=CHAT(2), generation)       // from the team API/FTL ("team/get" reader_key_masks, teams/ftl.go:740)
    derived   = HMAC-SHA512(key = PTK_seed[32], data = "Keybase-Derived-Team-NaCl-Chat-1")[0:32]   // libkb/constants.go:713
    K         = derived XOR mask       (32 bytes)
    ```
    Getting the PTK seed for a generation (team sigchain, key boxes to the user's per-user key/device) is the Teams subsystem (not specified here) and is the main external dependency of chat.
  - PUBLIC conversations (`tlfPublic == true`): `K` = 32 zero bytes, generation 1 (`publicCryptKey`, `chat/boxer.go:46-54`, `chat/teams.go:23-26`). Everyone, including the server, can read AND forge; sender-key verification (4.5) is the only authenticity.
  - Bots (`botUID` set, client header key `b`, present in V2 boxes too and covered by the signed-header comparison): the message keys come from the teambot key `HMAC-SHA256(team CHAT app key of the generation, botUID || [2] || "Keybase-Teambot-Key-1")` (Go `teambot.deriveTeambotKeyFromAppKey`) instead of the app key. Implemented (see `kbcore::bots`).
  - Legacy KBFS conversations (`membersType == 0` KBFS, or `kbfsCryptKeysUsed` nil/true): keys come from KBFS TLF crypt keys (`chat/tlf.go:114-165`). Implemented for `IMPTEAMUPGRADE` only: the team is found with `team/id?tlf_id=` and its chain must list the TLF (`team.kbfs` links: `kbfs.tlf.id`, `kbfs.legacy_tlf_upgrade{app_type, team_generation, legacy_generation, encrypted_keyset_hash}`). `team/get` returns `legacy_tlf_upgrade[{encrypted_keyset, team_generation, legacy_generation, app_type}]`: the hex SHA-256 of the base64 `encrypted_keyset` must equal the signed hash; base64 → msgpack `{v,e,n}` → secretbox with the team's CHAT application key at `team_generation` → msgpack `[{KeyGeneration, Key}]`, whose last generation must be `legacy_generation`. Messages with `kbfsCryptKeysUsed` nil or true use these keys at the message's generation; `false` uses the team keys. Pure KBFS conversations (no team) stay unsupported.
  - Past incarnations: a sender key from an earlier incarnation of the sender (before an account reset) is accepted, as Go's `CheckKID` does (it treats it as deleted, not revoked); the message is shown with a warning.
- **V1**: secretbox key = `K` directly for header and body.
- **V2/V3/V4**: `headerKey = DeriveSymmetricKey(K, "Keybase-Chat-Message-1")` where
  `DeriveSymmetricKey(in, reason) = HMAC-SHA256(key = reason_bytes, data = in)` (note: reason is the HMAC KEY and the secret is the data) (`libkb/naclwrap.go:646-667`; reason const `libkb/constants.go:628`). `bodyKey = headerKey` for normal messages. For exploding messages `bodyKey = DeriveFromSecret(teamEK_seed, "Derived-Ephemeral-Team-NaCl-SecretBox-ExplodingChat-1")` with `DeriveFromSecret(in, reason) = HMAC-SHA256(key = in, data = reason)` (`libkb/naclwrap.go:673-690`, const `libkb/constants.go:657`) [ephemeral: deferrable].
- Secretbox = NaCl `crypto_secretbox` (XSalsa20-Poly1305), 24-byte random nonce, output = `box(MAC||ciphertext)` as returned by Go `secretbox.Seal(nil, msg, &nonce, &key)` (16-byte tag first) (`chat/boxer.go:1892-1914`).

### 4.3 signencrypt scheme (`chat/signencrypt/codec.go`) byte-by-byte

Inputs: plaintext `P`, secretbox key `encKey` (32, = headerKey), ed25519 secret key (64-byte Go format seed||pub), prefix string `"Keybase-Chat-2"` (V2+) , 16-byte random `nonce` (the `n` field of `SignEncryptedData`).

```
chunk size C = 1<<20 bytes of plaintext (DefaultPlaintextChunkLength). Split P into full C-byte chunks, then ONE final chunk
(0 <= len < C, possibly EMPTY; if len(P) % C == 0 an empty final chunk is still emitted). Chat headers are << 1 MiB => exactly one chunk.
for chunk i (i = 0,1,..., u64):
  chunkNonce[24] = nonce[16] || u64_big_endian(i)[8]                          // makeChunkNonce, :144-150
  sigInput       = prefix_ascii || 0x00 || encKey[32] || chunkNonce[24] || SHA512(plaintext_chunk)[64]   // makeSignatureInput, :152-168
  signature[64]  = ed25519_sign(signKey, sigInput)                            // plain Ed25519, NO extra prefixing
  packet         = crypto_secretbox(key=encKey, nonce=chunkNonce, msg = signature[64] || plaintext_chunk)   // = 16B tag || ct
output = concat(packet_0, packet_1, ...)                                      // sealPacket :178-184, SealWhole :556
```
Open: split `sealed` into packets of exactly `C + 16 + 64 = 1048656` bytes except the final, which MUST satisfy `80 <= len < C+80` (a terminal short packet is always present: for plaintext of an exact multiple of C an empty terminal chunk of exactly 80 bytes follows; a missing/oversize terminal packet => truncation error); for each: secretbox-open with chunkNonce(i); first 64 bytes = signature, rest = plaintext; recompute sigInput with the chosen verify key and verify Ed25519; else error (`openPacket` `:186-203`, `OpenWhole` `:563-574`). The verify key is the 35-byte `verifyKey` KID's inner 32 bytes (`kbcrypto.KIDToNaclSigningKeyPublic`: require len 35, `bk[0]==0x01`, `bk[1]==0x20`, `bk[34]==0x0a`) (`kbcrypto/nacl_signing_key.go:46-56`; `chat/boxer.go:2007-2034`). Note the signature binds the **derived encryption key** (anti surreptitious-forwarding) and the unique nonce.

For a header `SignEncryptedData = {v: 1, e: <output>, n: <16-byte nonce>}` (`chat/boxer.go:1975-2005`). Note `n` is 16 bytes here but 24 bytes in `EncryptedData` (body).

Contrast: the V1 per-header signature (`prefix Keybase-Chat-1`) is a different scheme: plain `kbcrypto` SignV2 = `Ed25519(prefix || 0x00 || msg)` (`kbcrypto/nacl_signing_key.go:96-113`), result stored as `SignatureInfo{v: 2, s: sig[64], k: BinaryKID}` (`chat/boxer.go:1955-1973`).

### 4.4 Hashes

- `hashV1 = SHA-256` (`chat/boxer.go:2206-2209`).
- **Header hash** (V2+; used for `prev` pointers and replay/consistency checks), computed locally from the received ciphertext (`makeHeaderHash` `:1205-1225`): `SHA256( int32_BE(headerCiphertext.v) || headerCiphertext.n (must be exactly 16 bytes) || headerCiphertext.e )`. For V1: `SHA256(headerCiphertext.e)` (`:593`).
- **Body hash** (V2+, signed inside the header as `bodyHash`) (`makeBodyHash` `:1227-1243`): `SHA256( int32_BE(bodyCiphertext.v) || bodyCiphertext.n (24 bytes) || bodyCiphertext.e )`. For V1: `SHA256(bodyCiphertext.e)` (`:1717`).
- Note `int32_BE(v)` is 4 bytes (v=1 => `00 00 00 01`).

### 4.5 Unboxing algorithm (V2/V3/V4) — `unboxV2orV3orV4` (`chat/boxer.go:855-1034`) with `UnboxMessage` (`:328-410`) and `checkInvariants` (`:412-487`)

Pre-checks (`UnboxMessage`): `serverHeader` present; `clientHeader.conv.tlfid` non-empty else "unavailable" (restricted bots); `conv.public == clientHeader.tlfPublic` else permanent error. Then:

1. `headerHash` = per 4.4 over `headerCiphertext` (v, n(16), e).
2. Derive `headerKey`, `bodyKey` (4.2).
3. `verifyKey = boxed.verifyKey` must be non-nil. If `clientHeader.pm` (pairwise MACs) is non-empty (exploding V3/V4): see 4.7. Else if `verifyKey` equals the dummy key KID (`ed25519 key from 32 zero-byte seed`, `dummySigningKey`, `:1472-1482`) => error. [Pairwise MAC path deferrable.]
4. **Validate that the sender's device key**: `ValidSenderKey(sender uid, verifyKey, serverHeader.ctime)` (`:2116-2174`): the key (KID) must be a **device signing sub-key of `clientHeader.sender`** per that user's sigchain/UPAK (`CheckKIDForUID`); returns `(found, revokedAt, deleted)`. Not found => permanent error "sender key not found". If deleted => treat as revoked at time 0 (messages flagged suspect). If revoked at T: `valid iff T > serverHeader.ctime` else error "key invalid for sender at message ctime"; `revoked != nil` is propagated so the UI can mark the message ("sent from a since-revoked device"). Note this trusts the server's `ctime`.
5. `signEncryptOpen(headerCiphertext, headerKey, verifyKey, "Keybase-Chat-2")` => `headerPacked` (fails => permanent error). Decode as msgpack `HeaderPlaintext` union (`{version, v1}`); version must be 1 (V2..V10 => `HeaderPlaintextUnsupported{mi.crit}` => "needs newer client" error; if `crit` the message is critical).
6. Take `hp = HeaderPlaintextV1`: require `hp.headerSignature == nil` (must be nil in MBv2+). Build the verified header from `hp` (`conv, tlfName, tlfPublic, messageType, prev, sender, senderDevice, merkleRoot, outboxID, outboxInfo, kbfsCryptKeysUsed, em, b`; `bodyHash` separately) (`:1036-1081`).
7. If `bodyCiphertext.e` is non-empty: require `SHA256(v||n||e) == hp.bodyHash` (non-empty) (`verifyBodyHash` `:1103-1126`). Empty `e` = body deleted (expunged/deleted); skip body steps.
8. **Compare unsigned server-supplied `clientHeader` against the signed header** (`compareHeadersMBV2orV3` `:1128-1203`): `conv`(triple eq), `tlfName`, `tlfPublic`, `messageType`, `prev` (same length, element-wise `{id,hash}` equal), `sender`, `senderDevice`, `merkleRoot` (equal AND signed merkleRoot must be non-nil), `outboxID`, `outboxInfo`; for version > V2: `em` (ephemeral metadata) and `botUID`. **This is what binds `verifyKey` to `sender`**: the signed header says sender=X and the key was validated for X in step 4.
9. If body present: `secretbox_open(bodyCiphertext, bodyKey)` => msgpack `BodyPlaintext` union `{version, v1|v2}` (V1: `{messageBody}`; V2: `{messageBody, mi}` used only for PIN) => `MessageBody` (`unversionBody` `:1083-1101`). Unsupported body versions => error with `mi.crit`.
10. `checkInvariants`: `clientHeader.conv.Derivable(convID)` (sha256(triple)[2:] == convID[2:]); header `messageType` == the body's discriminant when a body exists; **replay check**: record `bodyHash` per `(convID, msgID)`; a bodyHash seen on a different msgID is a replay => permanent error (first writer wins) (`storage.CheckAndRecordBodyHash`); **prev-pointer consistency**: record `headerHash` for `(convID, msgID)` and every `prev` `{id, hash}`; any conflicting hash for the same id => permanent error (`storage.CheckAndRecordPrevPointer`).
11. Thread-level (`chat/prev.go`, run on a pulled thread): no duplicate IDs; every `prev.id < msg.id`; all prev pointers to the same id agree on the hash; if we hold the pointed-to message locally its locally computed `headerHash` must equal `prev.hash`.

Errors are classified *permanent* (render as an error-placeholder message forever) vs *transient* (retry later; e.g. missing keys, network). Go returns an "error message" (`MessageUnboxedError`) in the thread instead of failing the whole thread; do the same.

**V1 unboxing** (`unboxV1` `:581-738`): `headerHash = SHA256(e)`; secretbox-open header and body with `K` (key generation from the message); header is `HeaderPlaintext{v1}` with `headerSignature` set; verify `SHA256(body.e) == hp.bodyHash`; `ValidSenderKey(sender, headerSignature.k, serverHeader.ctime)`; verify the signature: re-serialize `hp` with `headerSignature = nil` using the Go msgpack handle and check `Ed25519("Keybase-Chat-1" || 0x00 || that_msgpack)` against `headerSignature.s` with key `headerSignature.k` (`verifyMessageHeaderV1` `:2057-2098`, `verify` `:2100-2114`); compare server header per `compareHeadersMBV1` (`:2212-2266`: no merkleRoot / outbox checks). **Verifying V1 needs byte-exact re-encoding of the struct as Go does.** Implemented (`crates/kbcore/src/chat/v1.rs`) and checked against the canned messages of `chat/boxer_canned_test.go`. Rules of the keybase go-codec fork: struct maps have their keys **sorted by codec name**; `omitempty` drops only nil pointers; nil slices and nil `[]byte` encode as nil; integers minimal; strings as str, `[]byte` as bin. Missing fields are re-encoded as their zero values. Signature version 0/1 signs the bytes directly, version 2 signs `prefix || 0x00 || msg`. Also require `boxed.verifyKey` empty for V1 (`:586`).

### 4.6 Boxing (sending) — exact steps for V2 (`BoxMessage` `chat/boxer.go:1577-1614`, `boxV2orV3orV4` `:1799-1890`, `Prepare` `chat/sender.go:824-1005`)

Given plaintext: `clientHeader` fields + `messageBody`:

1. Sender: `sender = own UID(16)`, `senderDevice = own DeviceID(16)` (`sender.go:59-88`).
2. `clientHeader.conv` = the conversation's triple; `tlfName` = canonical name (from `FindForEncryption` name info: team name, or implicit team canonical name); `tlfPublic`; `messageType`; `supersedes`/`deletes` per 6; `kbfsCryptKeysUsed = &false` for non-KBFS conversations (`sender.go:951-958`).
3. **Prev pointers** (`sender.go:90-196`, `chat/prev.go`): pull newest 50 messages (`getThreadRemote`, `pagination{num:50}`), unbox them, then `prev` = for every non-exploding valid message not yet pointed to by any other message's `prev` in that window: `{id: msgID, hash: its locally-computed headerHash}`. If none found, page older (max 5 more attempts), finally allow empty `prev` (e.g. brand-new conversation). Must be sorted? Go builds it from a map (unordered); no ordering requirement.
4. **MerkleRoot** (`attachMerkleRoot` `:1616-1635`, mandatory for V2+: sending without it errors): fetch the latest merkle root from the API (`GET merkle/root`, `libkb/merkle_client.go:747`; cached up to `ChatBoxerMerkleFreshness` = 10 min, `libkb/constants.go:156`) and set `merkleRoot = {seqno: i64, hash: bin}` where `hash` is the root hash bytes (`RootHash().bytes()`, the `hash` field of the merkle root, `libkb/merkle_client.go:2072-2077`). The server compares it against what the header says; signed copy must equal the plaintext copy (step 8 on receive). Receivers only require non-nil.
5. Optional hints Go sets via the nonblocking sender: `outboxID` (8 random bytes) and `outboxInfo {prev: max known msgID (>=1), composeTime: now ms}` (`chat/sender.go:1396-1419`, `chat/storage/outbox.go:68,183`). Dedup: server rejects a repeated `outboxID` (2515).
6. Key: latest base key `K` + `generation` (4.2); `headerKey = DeriveSymmetricKey(K, "Keybase-Chat-Message-1")`; `bodyKey = headerKey`.
7. Body: `BodyPlaintext = {version: 1, v1: {messageBody: MessageBody}}` (V2 body wrapper only for PIN: `{version:2, v2:{messageBody, mi:{crit:false}}}` `:1784-1797`); `bodyBytes = msgpack(BodyPlaintext)`; `nonceB` = 24 random bytes; `bodyCT = secretbox(bodyKey, nonceB, bodyBytes)`; `bodyEncrypted = {v:1, e:bodyCT, n:nonceB}`.
8. `bodyHash = SHA256(int32_BE(1) || nonceB || bodyCT)`.
9. Header: `HeaderPlaintext = {version: 1, v1: HeaderPlaintextV1}` with keys `conv, tlfName, tlfPublic, messageType, prev, sender, senderDevice, kbfsCryptKeysUsed, bodyHash, outboxInfo, outboxID, merkleRoot, em, b` and **`headerSignature` omitted** (nil) (`protocol/chat1/local.go:2064-2080`). Encode with msgpack (map, as in section 2).
10. `signEncrypt` (4.3) of that msgpack with `headerKey`, the **device signing secret key**, prefix `"Keybase-Chat-2"` and a 16-byte random nonce => `SignEncryptedData{v:1, e, n}` => `headerCiphertext = {v:1, e, n}`.
11. `verifyKey = device signing BinaryKID` (35 bytes: `01 20 || pub32 || 0a`), `keyGeneration = K's generation`, `version = 2`, `clientHeader` = same values as signed (plus `supersedes`, `deletes`, `deleteHistory`, `pm` nil), `serverHeader` omitted.
12. Size limits enforced by the server/client checker (`chat/msgchecker/constants.go`): TEXT body <= 10000 chars (boxed body ciphertext <= 11000 bytes), HEADLINE <= 280, topic name <= 20, reaction <= 10000.
13. Call `postRemote` (3.4). On success use `msgHeader` as the `serverHeader` for local display; local unbox of the sent message can reuse the known key (`Send` end, `sender.go:1297-1306`).

The device signing key = the device's NaCl ed25519 signing secret key (from the locked device keys / secret store; needs the device's LKS-decrypted key, outside chat scope). `kp.Private` 64 bytes: Go `ed25519.PrivateKey` format (seed(32) || public(32)); with Rust `ed25519-dalek` sign using the seed.

### 4.7 Ephemeral (exploding) messages and pairwise MACs — **deferrable**

- Exploding message: `clientHeader.em = {l: lifetime seconds, g: teamEK generation, u?: explodedBy}`; MessageBoxed V3/V4. `bodyKey` from the team ephemeral key (4.2) and `etime = rtime + min(lifetime, lifetime - (serverHeader.n - serverHeader.ctime))` (`protocol/chat1/extras.go:961-972`); after etime the client must drop the body. Key retrieval requires the team ephemeral-key (teamEK) subsystem: not available w/o it. Without teamEK: show "exploding message (cannot decrypt)" error placeholders; do **not** fail the thread.
- Pairwise MACs (V4 on small teams): header is signed with the all-zero-seed dummy ed25519 key; `pm[recipientDeviceEncKID_hex] = HMAC-SHA256(key = DeriveFromSecret(NaCl box.Precompute(senderDHPriv, recipDHPub), "Derived-Chat-Pairwise-HMAC-SHA256-1"), data = headerHash)` (`chat/boxer.go:1748-1782`, validation `:753-815`). Receiver validates the MAC addressed to its own device encryption KID and uses the **sender device's encryption KID** (from UPAK) as the key to validate; the dummy signature then proves nothing. Skip in v1 (treat V3/V4 with `pm` as undecryptable).

---

## 5. Message body types and display rules

### 5.1 MessageType enum (`protocol/avdl/chat1/common.avdl:50-69`)

`0 NONE, 1 TEXT, 2 ATTACHMENT, 3 EDIT, 4 DELETE, 5 METADATA, 6 TLFNAME, 7 HEADLINE, 8 ATTACHMENTUPLOADED, 9 JOIN, 10 LEAVE, 11 SYSTEM, 12 DELETEHISTORY, 13 REACTION, 14 SENDPAYMENT, 15 REQUESTPAYMENT, 16 UNFURL, 17 FLIP, 18 PIN`.
TopicType: `0 NONE, 1 CHAT, 2 DEV, 3 KBFSFILEEDIT, 4 EMOJI, 5 EMOJICROSS`.

### 5.2 MessageBody union (`protocol/chat1/local.go:1213-1232`)

Map `{messageType: int, <case key>: struct}` with case keys: `text, attachment, edit, delete, metadata, headline, attachmentuploaded, join, leave, system, deletehistory, reaction, sendpayment, requestpayment, unfurl, flip, pin`. Struct shapes (`protocol/chat1/local.go`, line refs):

```
text (199):   { body: string, payments: [TextPayment], replyTo?: uint, replyToUID?: bin16,
                userMentions: [{text: string, uid: bin16}], teamMentions: [{name: string, channel: string}],
                liveLocation?: {endTime: i64}, emojis: {string -> HarvestedEmoji} }
edit (292):   { messageID: uint, body: string, userMentions: [...], teamMentions: [...], emojis: {...} }
delete (341): { messageIDs: [uint] }
reaction (1146): { m: uint (target msg id), b: string (e.g. ":+1:"), t?: bin16 (target uid), e: {string -> HarvestedEmoji} }
headline (361): { headline: string, emojis: {...} }
metadata (282): { conversationTitle: string }           // channel (topic) name
join (1107):  { joiners: [string], leavers: [string] }
leave (1139): { }
deletehistory (990): { upto: uint }                      // exclusive upper bound
pin (422):    { msgID: uint }
attachment (1000): { object: Asset, preview?: Asset, previews: [Asset], metadata: bin, uploaded: bool,
                userMentions, teamMentions, emojis }
attachmentuploaded (1076): { messageID: uint, object: Asset, previews: [Asset], metadata: bin }
unfurl (1201): { unfurl: UnfurlResult, messageID: uint }
system (674): { systemType: int (0 ADDEDTOTEAM,1 INVITEADDEDTOTEAM,2 COMPLEXTEAM,3 CREATETEAM,4 GITPUSH,5 CHANGEAVATAR,6 CHANGERETENTION,7 BULKADDTOCONV,8 SBSRESOLVE,9 NEWCHANNEL), <case>: {...} }
sendpayment/requestpayment/flip: stellar/flip payloads, render as "[unsupported]"
HarvestedEmoji (protocol/avdl/chat1/emoji.avdl:39): { alias, isBig, isCrossTeam, source }   // may be ignored; send emojis as nil
TextPayment: { username: string, paymentText: string, result: {resultTyp:int, error?: string, sent?: string} }
Asset (protocol/avdl/chat1/common.avdl `Asset`): { filename, region, endpoint, bucket, path, size:i64, mimeType, encHash:bin, ptHash:bin, key:bin, verifyKey:bin, title, nonce:bin, metadata:{assetType:int, image?|video?}, tag:int }
```
Plain text send body: `{"messageType": 1, "text": {"body": "<utf8>"}}` (all other text fields may be nil/omitted; Go's text path sets only `Body`, `chat/server.go:~985`).

Required header/body invariants per type when SENDING (`chat/server.go:810-1000`, `chat/sender.go:261-379, 428-465`):
- TEXT: `supersedes=0`, no `deletes`.
- EDIT: header `messageType=3`, `supersedes=<target id>`; body `edit{messageID: <target id>, body: <new text>}`. Only own TEXT/ATTACHMENT may be edited (server enforced; see 5.4).
- DELETE: header `messageType=4`, `supersedes=<target id>`, `deletes=[target, plus ids of reactions/unfurls attached to it (serverHeader.r/u), plus ids of EDIT/ATTACHMENTUPLOADED messages that reference it]`; body `delete{messageIDs: same list}` (`getAllDeletedEdits` `:261-378`). For a minimal client, `deletes=[target]` plus `serverHeader.r`/`u` and any edits you know of. Deletable types: TEXT, ATTACHMENT, EDIT, ATTACHMENTUPLOADED, REACTION, REQUESTPAYMENT, UNFURL, PIN, HEADLINE, SYSTEM(some), FLIP (`protocol/chat1/extras.go:190-202`).
- REACTION: header `messageType=13`, `supersedes=<target id>`; body `reaction{m: <target id>, b: ":emoji:"}` (Go also sets `t` = target author uid) (`chat/server.go:1010-1024`, `sender.go:428-465`). **Toggle semantics**: if the same user already has this reaction on the target, Go instead sends a `DELETE` whose `supersedes`/`deletes` = the earlier reaction's message ID.
- DELETEHISTORY: `body.deletehistory{upto}` AND `clientHeader.deleteHistory = {upto}` must be equal (`preBoxCheck` `chat/boxer.go:1637-1662`); other types must have `deleteHistory` nil.
- METADATA/HEADLINE/JOIN/LEAVE: no supersedes.

### 5.3 What the GUI shows (visibility)

Visible as a list item (`VisibleChatMessageTypes`, `protocol/chat1/extras.go:235-246`): TEXT, ATTACHMENT, JOIN, LEAVE, SYSTEM, SENDPAYMENT, REQUESTPAYMENT, FLIP, HEADLINE, PIN. Everything else (EDIT, DELETE, ATTACHMENTUPLOADED, REACTION, UNFURL, DELETEHISTORY, METADATA, TLFNAME) is bookkeeping applied to other messages or conversation state, not rendered. Snippet (inbox preview) types: `SnippetChatMessageTypes`.

### 5.4 Applying supersedes (`chat/supersedes.go:162-340`, `chat/utils/utils.go:633-655`)

Algorithm over a list of unboxed messages (newest first from the server; process by ID):
1. For each message M in the thread build `superseders(M)` = messages whose **signed body** targets M. Use the ID in the *signed body*, not the unsigned `clientHeader.supersedes` ("We use the message ID in the body over the field in the client header to avoid server trust", `utils.go:643-644`): EDIT => `edit.messageID`; REACTION => `reaction.m`; DELETE => every id in `delete.messageIDs`; ATTACHMENTUPLOADED => `attachmentuploaded.messageID`; UNFURL => `unfurl.messageID`. Also, the server's `serverHeader.supersededBy`, `r` (reaction IDs), `u` (unfurl IDs) tell you which message IDs to fetch (`getMessagesRemote`) if they are not in the window.
2. Sort superseders by ID ascending and fold: 
   - `EDIT`: replace the TEXT body with `edit.body` (keep original payments/replyTo; for ATTACHMENT set title). Replace mentions with the edit's. Result displayed as "edited". Later edits win (ascending order).
   - `ATTACHMENTUPLOADED`: replace attachment body with the uploaded object/previews, `uploaded=true`.
   - `REACTION`: add to `reactions[body][senderUsername] = {ctime, reactionMsgID}` (not a replacement).
   - `UNFURL`: attach unfurl.
   - `DELETE` (any DELETE that targets it, valid-full): the message is **removed** from display (non-ephemeral) (`transform` returns nil/isDelete).
   - `DELETEHISTORY(upto)`: every message with `id < upto` and type deletable-by-delete-history (all except NONE, DELETE, TLFNAME, DELETEHISTORY) is removed. Also honor the conversation's `expunge.upto` from the inbox (retention).
3. Messages whose body is empty (`bodyCiphertext.e == ""`) and not otherwise superseded are dropped (deleted by history/retention/explosion).
4. The Go client does NOT itself check in this transform that the editor equals the original author (or that a deleter is the author/admin); it relies on server authorization. **Add your own check**: apply an EDIT only if `edit.sender == target.sender` (signed header `sender`); apply a DELETE only if `delete.sender == target.sender` or the deleter is a team admin/owner (needs team role); apply DELETEHISTORY only if the sender's verified role (by user version) is admin or above (implicit-team owners qualify, implicit-team readers do not; official policy server-enforced). An applied EDIT carries the editor's device and revocation warning onto the shown message. See section 7 risks.
5. Reactions render as a map `{emoji -> {username -> ctime}}`; a reaction deleted by its author (DELETE targeting the reaction message) removes that user's entry.

Display fields: sender username/device name come from the verified `sender` UID/`senderDevice` via the user's sigchain (not the server's `senderUsername` hints); ctime for display is `serverHeader.ctime` (server-supplied, unsigned). `rtime` (receive time) is local. `serverHeader.supersededBy != 0` indicates edited/deleted from the server's perspective only (unsigned hint).

---

## 6. What to implement first / what can be deferred and the consequences

Minimum viable "read + send plain text in team/implicit-team conversations":

1. TLS + framing + `authenticateSessionToken` (NIST) + ping + `broadcastMessage` handler (sections 1-2).
2. `getInboxRemote`, `getThreadRemote`, `getMessagesRemote`, `postRemote`, `markAsRead` (section 3).
3. Unbox V2 (V3 non-exploding) + body types TEXT, EDIT, DELETE, REACTION, HEADLINE, METADATA, JOIN, LEAVE, SYSTEM (display name), DELETEHISTORY (section 4-5).
4. Team CHAT application key retrieval (Teams subsystem) and device-key verification of the sender (user sigchain). These are **the two large dependencies**; the rest of chat is small.

Deferrable items and security consequences of skipping:

| Skipped | Consequence |
|---|---|
| **Sender-key validation (`ValidSenderKey`, step 4.5.4)** | Any holder of the conversation key can forge messages "from" any other member (signature only proves *some* key signed). In **public** chats the key is all zeros, so anyone, including the server, can forge. Must NOT be skipped for public conversations; for private teams it lets a malicious/ex member impersonate members. If you skip it, label every message unverified. |
| Revocation check (`revokedAt` vs ctime) | Messages from a stolen/revoked device show as normal. Cheap once you have the UPAK; Go only flags, and rejects when key was revoked *before* ctime (server-provided ctime, so weak). |
| Signature verification of the header itself | Never skip: this is the authenticity of sender/convID/prev/bodyHash. |
| Body hash check (4.5.7) | Server could swap the encrypted body under a valid signed header only if it also has the body key; low risk, but cheap, keep. |
| Header-vs-signed comparison (4.5.8) | Server could present a different conv/tlfName/sender/messageType/prev than was signed (e.g. reattribute message to another sender/device, move across conversations). Required to bind `verifyKey` to `sender`. Never skip. |
| `Derivable(convID)` check | Cross-conversation replay of a validly signed message into another conversation. Keep (cheap). |
| Replay / duplicate body-hash tracking and header-hash/prev-pointer consistency (`checkInvariants`, `prev.go`) | Server can replay old messages or present inconsistent histories (fork/omission) to different clients undetected (prev pointers are the only anti-reordering/anti-truncation mechanism). Requires persistent local storage; can be deferred but then there is no protection against a malicious server reordering/dropping/duplicating messages. |
| Supersede authorship checks (section 5.4 step 4) | Official client trusts the server here; if you also skip them a malicious server (or sender, via forged unsigned header fields) could alter/delete others' messages in your display. Add the sender-equality check, it is cheap. |
| Merkle root | Sending requires it (non-nil). Receiving: only required non-nil; Go does not verify the root against the merkle tree for chat. |
| Attachments (S3, signencrypt of asset chunks with `Keybase-Chat-Attachment-1`) | Show as "[attachment]" with filename/size from the signed body; the object bytes are fetched/decrypted separately (chunked signencrypt, key in `asset.key`, verifying key in `asset.verifyKey`, nonce `asset.nonce`; `encHash`/`ptHash` hash checks). Nothing unsafe by not rendering. |
| Exploding messages / teamEK / pairwise MAC | Cannot read or send them; show placeholder. If instead you **send** a normal message in a conversation whose retention policy is EPHEMERAL (`RetentionPolicyType 4`) the server rejects with 2519. Never try to display exploded content past etime. |
| KBFS legacy keys (membersType KBFS / `kbfsCryptKeysUsed` != false), V1 messages | Implemented for KBFS-upgraded implicit teams and V1; pure KBFS conversations show as undecryptable. |
| Search, unfurls, flips, payments, emoji, typing, notification settings, retention, journeycards | Not required. |
| TLS CA pinning | Do not skip: chat transport confidentiality/ordering relies on it (the app-layer crypto protects content, but a MITM could still drop/replay at transport level and see metadata). |

---

## 7. Open questions / risks

1. **Wire framing/compression are from-memory** (the `go-framed-msgpack-rpc` library is not in this tree): length-prefix encoding, array shapes for type 4 and compressed type-1 results, ctype numbering and whether a plain type-0 call to a `@compression_type("gzip")` method is accepted and answered uncompressed. Capture one real session (or use `KEYBASE_...` debug logging of the Go client) to confirm before building on it. Also confirm `DefaultMaxFrameLength`.
2. Resolved (live): `authenticateSessionToken` alone is sufficient for the read RPCs. Original question: whether `authenticateSessionToken` alone (without `syncAll`) is sufficient for the server to accept `getInboxRemote`/`getThreadRemote`/`postRemote`/`markAsRead`. Go code does call it that way when `auth == nil` (`service/gregor.go:1401`) but we have no server source. Fall back to `syncAll` (needs msgpackzip) if the server demands it.
3. NIST details to double check against a live 401: `Generated` must be within server tolerance; `Hostname` is `keybase.io` regardless of gregor host; whether staging uses a different `nistVersion`.
4. **Teams dependency**: obtaining the CHAT app key needs the team sigchain + PTK seed (boxed to user per-user-key/device encryption key) + reader key mask from `team/get`. For implicit-team 1:1 chats this still applies. Not specified here; a stand-alone Rust client needs a Teams/FTL spec (keybase1 `FastTeamLoad`). Per-user key (PUK) handling is also required.
5. **Sender verification dependency**: `CheckKIDForUID` needs user sigchain loading (`user/lookup`, sigchain replay with eldest/sibkey/revocation and device attributes) to answer "was KID a device signing key of UID, and when was it revoked". Without it you cannot do 4.5 step 4.
6. **MBv1 verification requires byte-exact Go msgpack re-encoding** (4.5). Resolved: a faithful encoder, verified against Go's canned vectors.
7. msgpack edge: Go `[]byte`/slice nil => `nil` (0xc0). Make sure every Rust deserializer accepts nil for arrays, maps, bytes and strings, and bin vs str for bytes fields. Also accept ints of any width for enums (unknown enum values must not abort the thread).
8. `GetThreadQuery`/pagination semantic for `previous`/centered/unreadline modes is server-defined and was only exercised via `next` here; `Pagination.last` semantics ("fewer results than requested") are taken from `common.avdl` comment.
9. **Supersede authorization** is server-enforced in the official client; unknown precisely what the server checks (edit-by-author, delete-by-admin). Our extra client-side checks (5.4.4) may be stricter than Go (team admin role needed for admin deletes).
10. Exact error code => behavior mapping for `postRemote` (retry on 2518 needs fresh `prev`/topicNameState; 2515 means duplicate outboxID); full list of `libkb.Chat*Error` statuses is in `protocol/keybase1/constants.go:131-152` and the AVDL `StatusCode` enum, not all analysed.
11. Method-name literals for `@lint("ignore")` RPCs (`SetConversationStatus`, `GetUnreadUpdateFull`) keep capitalised first letter in the generated Go string; re-check each generated string in `protocol/chat1/remote.go` when implementing.
12. Clock source: NIST `Generated` and `OutboxInfo.composeTime` use local time; `serverHeader.ctime/n` are server time; ephemeral `etime` uses server-relative arithmetic (`extras.go:961`).
13. `chat-1.core.keybaseapi.com` is signed by KBFSProdCA (live); Go trusts both, so do we. Staging uses `KBFSDevCA` (not copied here; `libkb/ca.go:138+`).
14. Ephemeral keys (teamEK/userEK/deviceEK) and `pm` pairwise MAC format were described only at the primitive level; implementing them needs the ephemeral key spec (`go/ephemeral`).


## 8. Client request bounds

The standalone client verifies at most eight inbox summaries at once. Each chat RPC
connection admits at most sixteen application calls, with a separate single slot for
keepalive pings. The call deadline includes waiting for admission. Cancelled queued calls
are skipped; sent calls retain their slot until a response, connection closure or the
original deadline. A socket write that takes longer than thirty seconds closes the
connection, waking queued callers so reconnect can proceed.

At most two full attachment sends run at once across this process. Admission happens
before conversation and team lookups; retention is refreshed after waiting, and the slot
stays held through final posting. Standalone file uploads share the same admission gate.
Preprocessing workers retain the slot even if their async caller is cancelled. Each asset
still has at most four multipart requests in flight, including for a file's preview.

The HTTPS API admits at most eight requests across all handles and sessions in this
process. HTTP 429 and 503, and Keybase throttling statuses 210 and 602, establish a shared
cooldown before any further requests are admitted. `Retry-After` supports delay seconds
and all three HTTP-date forms; a missing or invalid value uses sixty seconds. Waiting for
admission or cooldown is cancellable and fails after thirty seconds without sending.

A text or attachment post refreshes stale local state and retries once only for statuses
2519 (retention policy changed), 2634 (team generation changed), 2900 (ephemeral key
generation changed) and 2905 (missing pairwise MAC recipients). It reuses the outbox id;
attachments also reuse the uploaded body. Authentication, permission and throttling
refusals propagate without that automatic retry. A failed HTTP status always remains an
error even if the response contains an application success code.
