# Device-to-device provisioning (kex2): implementation spec

How a new device is signed in by one of the user's existing devices, with a secret phrase (or
its QR code) shown on one device and entered on the other. Extracted from the upstream Go
client: `go/kex2/` (transport and protocol driver), `go/libkb/kex2_secret.go`,
`go/libkb/kex2_router.go`, `go/engine/kex2_provisionee.go`, `go/engine/kex2_provisioner.go`,
`go/engine/login_provision.go` (`deviceWithType`), `go/engine/device_add.go`, the protocol
files `protocol/keybase1/kex2provisionee{,2}.go`, `kex2provisioner.go`, and the GUI in
`shared/provision/code-page/`. Implemented in `crates/kbcore/src/kex2.rs` (transport, phrase,
RPC) and `crates/kbcore/src/kex2/provisionee.rs` (the new-device side), `kex2/provisioner.rs` and
`client/add_device.rs` (the existing-device side), `passphrase.rs` (the LKS secret from the
Keybase password).

Terms: the **provisioner** (X) is an existing, active device of the user; the **provisionee**
(Y) is the new device. Both generate a secret; the session runs on whichever secret is entered
on the other device first.

## 1. Secret and phrase (`libkb/kex2_secret.go`, `libkb/secwords.go`, `libkb/constants.go:556-562`)

- Words: the BIP-0039 English list (2048 words, `secwords`), chosen uniformly with a CSPRNG.
  `secWordCount(entropy) = ceil(entropy / 11)`: 88 bits → **8 words** (`Kex2PhraseEntropy`),
  99 bits → 9 words (`Kex2PhraseEntropy2`).
- Types (`Kex2SecretType`):

  | type | phrase | scrypt N | salt |
  |---|---|---|---|
  | V1Desktop (1) | 8 words | 2^17 (`Kex2ScryptCost`) | empty |
  | V1Mobile (2) | 8 words + `" four"` (`kexPhraseVersion`) | 2^10 (`Kex2ScryptLiteCost`) | empty |
  | V2 (3) | 9 words | 2^10 | the uid's 16 bytes |

  All: `secret = scrypt(phrase, salt, N, r=8, p=1, 32 bytes)`.
- Which type is *generated* (`deviceWithType`, `DeviceAdd.Run`): V1Mobile if either device is a
  phone, else V1Desktop. V2 is never generated today but must be accepted when typed.
- Which type a *typed* phrase is (`kex2TypeFromPhrase`, split on single spaces): 8 words →
  V1Desktop; 9 words ending in `four` → V1Mobile; other 9 words → V2; else error.
  `MakeCheckKex2SecretPhrase` also requires every word (after dropping a trailing `four`) to be
  in the list; the official prompt allows 10 attempts with the hint "Wrong secret phrase. Please
  try again." We normalise typed input by lowercasing and collapsing whitespace before checking
  (the words are all lowercase ASCII).
- The phrase is never stored. The QR code (`shared/provision/code-page/qr-image.tsx`) encodes
  **the phrase text itself** (`qrcode-generator`, type number 4, error correction L, byte mode).
  The longest generated phrase is 8×8 + 8 + 4 = 76 bytes, which fits version 4-L (78 bytes).
  The official desktop app shows the phrase as text when both devices are computers, and the QR
  code when a phone is involved; it shows both tabs either way.

## 2. Transport (`kex2/transport.go`, `libkb/kex2_router.go`)

- `SessionID = HMAC-SHA256(key = secret, msg = "Kex v2 Session ID")` (32 bytes).
- `DeviceID` (16 bytes) = the binary keybase1 device id of the sender (the provisionee uses its
  freshly generated device id, the provisioner its own device id). Used to tell the two ends
  apart.
- Each `Write(buf)` becomes one message with `seqno` = 1, 2, 3, … per sender.
  - `inner = msgpack([senderID: bin16, sessionID: bin32, seqno: uint, payload: bin])` (struct
    `toarray`).
  - `outer = msgpack([senderID, sessionID, seqno, nonce: bin24 (random), payload:
    secretbox(inner, nonce, key = secret)])`.
  - An **empty payload** means EOF (`Close`); a writer never sends an empty buffer otherwise.
- Router (both API calls without a session; `kexAPITimeout`: 5 retries, initial timeout ≥ 3 s):
  - `POST kex2/send` (form): `I` = hex(sessionID), `sender` = hex(deviceID), `seqno` = decimal,
    `msg` = base64std(outer).
  - `GET kex2/receive`: `I`, `receiver` = hex(our deviceID), `low` = next expected seqno, `poll`
    = milliseconds to long-poll (capped at 5000, `HTTPPollMaximum`). Reply
    `{"msgs":[{"msg": base64std(outer)}…], "status":{…}}`, the other side's messages with seqno
    ≥ low, in order; an empty list after the poll means "nothing yet".
- Receiving checks, in order (`decryptIncomingMessage`): outer decodes; secretbox opens with the
  secret; inner decodes; outer and inner sender/session/seqno agree (`ErrBadMetadata`); session
  is ours (`ErrWrongSession`); sender is not us (`ErrSelfReceive`); `seqno == last + 1`
  (`ErrBadPacketSequence`). The first error kills the stream. Only someone who knows the secret
  can produce a message that opens, so the secret authenticates both ends to each other.
- Reads time out after the session timeout (Go: 60 minutes for both engines).

## 3. RPC over the transport

The byte stream carries `go-framed-msgpack-rpc` frames: `msgpack(uint length) || msgpack(body)`,
each frame written with one `Write` (so one kex2 message). Bodies: call `[0, seqid, method,
[arg]]`, response `[1, seqid, error, result]` (error `nil` or a string), notify `[2, method,
[arg]]`. Arguments are msgpack maps keyed by the `codec` names below; `[]byte` is msgpack bin,
KIDs/UIDs/strings are msgpack str.

| protocol.method | arg | result |
|---|---|---|
| `keybase.1.Kex2Provisioner.kexStart` (notify, served by X) | `{}` | – |
| `keybase.1.Kex2Provisionee2.hello2` (served by Y) | `{uid, token, csrf, sigBody}` | `{encryptionKey: KID, sigPayload: string, deviceEkKID: KID}` |
| `keybase.1.Kex2Provisionee2.didCounterSign2` (served by Y) | `{sig: bin, ppsEncrypted: string, pukBox?: {generation, box, receiverKID}, userEkBox?: {…}}` | nil |
| `keybase.1.Kex2Provisionee.hello` / `didCounterSign` (V1, served by Y) | legacy; X falls back to them only if Y answers "protocol not found: keybase.1.Kex2Provisionee2" | |

## 4. Who connects to whom (`kex2/provisionee.go`, `kex2/provisioner.go`)

- **Y** starts serving on a connection keyed by **its own** secret. Two ways forward:
  1. X's user typed (or scanned) Y's phrase: X opens a connection on Y's secret and calls
     `hello2` right away. Y is already listening.
  2. Y's user typed X's phrase: Y closes its own connection (sends EOF there), opens one on X's
     secret, serves on it **and** sends `kexStart` as a client on the same connection. X, which
     serves `kexStart` on its own secret, then calls `hello2` on that connection.
- **X** (when it has its own secret) serves `kexStart` on it and waits for either `kexStart` or a
  typed Y phrase (then it opens a connection on Y's secret and calls `hello2` directly).
- After `hello2` returns, X counter-signs and calls `didCounterSign2`; Y finishes when that call
  returns (Y keeps going even if X disappears after `didCounterSign2` started).

## 5. The provisionee (`engine/kex2_provisionee.go`, `login_provision.go:deviceWithType`)

Before kex: Y knows the username (so the uid, which the V2 secret is salted with and every hello
must match), picks the other device's type (sets the secret type), and asks for the new device
name **before** starting (so no delay during kex). Device id: `NewDeviceID` (15 random bytes +
`0x18`). Device type: `desktop`.

`hello2(arg)`:
1. `arg.uid` must equal the expected uid ("Provisioner is a different user than we wanted.").
   The username is read from `sigBody`'s `body.key.username`.
2. Generate the signing (Ed25519) and encryption (Curve25519) keys.
3. `sigBody` is X's *skeleton* sibkey link (`KeyProof` with `Delegator{ExistingKey: X's signing
   key, DelegationType: sibkey}`): a complete v1 link (`body.key` = X's KID, uid, username,
   eldest; `body.merkle_root`; `body.type = "sibkey"`; `ctime`, `expire_in`, `prev`, `seqno`,
   `tag`, `client`), without `body.device` and without a `body.sibkey` section (no new key
   yet), which Y fills in:
   `body.device = {id, kid: Y's signing KID, name, status: 1, type: "desktop"}`
   (`Device.Export(sibkey)`), `body.sibkey.kid = Y's signing KID`.
4. Reverse signature: set `body.sibkey.reverse_sig = null`, sign the JSON (Go `encoding/json`:
   sorted keys, no whitespace) with Y's signing key (NaclSigInfo v0, armored), put it in
   `body.sibkey.reverse_sig`.
5. Reply `{sigPayload: that JSON, encryptionKey: Y's encryption KID, deviceEkKID}`. Go puts a
   fresh device EK's KID there so X can box the current user EK to it; an empty KID makes X skip
   the user EK box (as Go does without an EK library).

X (`CounterSign2`) rebuilds the link from **its own** skeleton plus only `body.device` (parsed and
re-exported) and `body.sibkey.kid` from Y's reply, checks the reverse signature over it, and
signs it with its device signing key. It sends `sig` = the armored NaclSigInfo (base64 bytes),
`ppsEncrypted` = its passphrase stream (msgpack `{passphraseStream, generation}`) boxed to Y's
encryption key, `pukBox` = its latest per-user-key seed boxed by X's encryption key to Y's
(`PrepareBoxForNewDevice`; absent if the user has no PUK), and maybe `userEkBox`.

`didCounterSign2(arg)` in Go: open `ppsEncrypted`; load self by username; decode `sig`
(`sigID` = sha256 of the packet, `linkID` = sha256 of the payload, `seqno`, `body.key.eldest_kid`,
`body.key.kid`); build the subkey link for Y's encryption key signed by Y's signing key
(`Delegator{ExistingKey: Y signing, NewKey: Y enc, subkey, Seqno: sibkey seqno + 1,
PrevLinkID: sibkey linkID}`); post the LKS server half (`device/update`, uses the pps); save
keys; `POST key/multi` with `sigs = [sibkey args (sig = X's sig, signing_kid = X's KID),
subkey args]`, `per_user_key = {boxes: [pukBox], generation}` and the EK rebox, authenticated by
**X's session**: `hello2`'s `token`/`csrf` (from X's `new_session`), sent as `X-Keybase-Session`
and `X-CSRF-Token`. Go does *not* call `MerkleCheckPostedUserSig` here.

### 5.1 What we do differently (all stricter or local-only)

- We check X before signing anything: in `hello2` we load our Merkle-anchored sigchain and
  require that `sigBody` is a sibkey link that extends exactly our chain tail (`seqno = tail + 1`,
  `prev = tail link id`), for our uid, username and eldest KID, and that its signer `body.key.kid`
  is an **active sibkey of an active desktop or mobile device** of ours. Otherwise we answer with
  an error and stop.
- In `didCounterSign2` we decode `sig`, verify it, and require its payload to be exactly (as
  JSON) the link we reverse-signed, signed by the same active device key. Only then is anything
  posted.
- The PUK box must be for our encryption key, come from an encryption subkey of the user, open,
  and derive the public keys of the sigchain's latest generation (as any PUK box). A user with
  per-user keys must send one.
- The pps (passphrase stream) does not protect our keys: those live in the vault, as with
  paper-key provisioning, and we post no device EK (`deviceEkKID` is empty; our ephemeral-key
  machinery makes the device EK after login). We open it and keep only its LKS part
  (`stream[96..128]`, the LKS client half, which is all an LKS-only stream from Go's secret
  store holds) and its generation, in the vault with the device keys, for adding devices later
  (§6). A pps that does not open or is malformed (not 128 bytes, generation < 1, all-zero LKS
  part) is not kept; the login goes on. It is never logged.
- Go posts `device/update` (`PostDeviceLKS`: `device_id`, `type`, a fresh random
  `lks_server_half`, `ppgen`, `lks_client_half` = the client half sealed to the new encryption
  key from a throwaway key, `kid`, `platform`) with X's session **before** `key/multi`. We post
  the same once our device is on our Merkle-anchored chain, with our own session (as sign-up
  does): best effort, a failure is logged. The server half is not kept (it only matters to Go's
  local key storage). With it, `passphrase/recover?kid=<our encryption KID>` returns the client
  half to this device later, and Go's password change (`passphrase/replace`) re-seals it for us.
- The login is bound to the unlocked vault and lifecycle epoch it was started in, and runs only
  on a vault without an account; this is checked again after the provisioning lock is taken and
  in the staging write itself.
- The new device is staged in the vault (pending, with our sibkey link's seqno) before
  `key/multi`, like paper-key provisioning, and the time of the post is recorded right before it
  is sent. A clear server rejection unstages it; an unclear failure is reconciled against our
  sigchain. As only X's session can post it, an interrupted login is settled from the sigchain
  alone (on failure, cancel, or the next start), reusing the staged keys:
  - never posted: discarded (the vault is left without an account);
  - our signing key on our Merkle-anchored chain: finished as usual;
  - another link holds our seqno on our Merkle-anchored chain (our link can never be added):
    discarded;
  - otherwise kept pending, however long ago it was sent: absence from the chain at some time
    does not prove the request cannot still apply, and deleting the keys could orphan a device
    added later. The app shows "Finishing login…" with the reason and a Retry button; it is
    also checked again on every start.
- After posting we poll our **Merkle-anchored** sigchain until it contains our sibkey link (by
  link id) at the expected seqno and shows the new device's signing and encryption keys as active
  (`MerkleCheckPostedUserSig`, which Go skips here), then log in as the new device as usual.

## 6. The provisioner ("Add a device")

### 6.1 Go (`engine/device_add.go`, `engine/kex2_provisioner.go`, `kex2/provisioner.go`)

`DeviceAdd` asks for the new device's type (`ChooseDeviceType`: computer or phone), makes our
secret (V1Mobile if either device is a phone, else V1Desktop), gets the passphrase stream
(`GetPassphraseStreamStored`) **before** showing the phrase, then runs `Kex2Provisioner`
while showing our phrase and accepting the new device's (`DisplayAndPromptSecret`, up to 10
tries; a typed phrase is checked as in §1 and salted with our uid for V2). The official GUI
(`shared/devices/add-device.tsx`, `provision/code-page`) offers "Add a computer", "Add a
phone or tablet" and "Create a paper key"; on an existing device the code page opens on
"Type the 8-word (phone: 9-word) secret code" for a computer and on the QR code for a phone,
and says "Ready to authorize using <this device>". The new device picks its own name.

`Kex2Provisioner.Run`: load self, `ClearPassphraseStreamCacheIfOutdated`, our signing and
encryption keys, then `RunProvisioner` (§4: serve `kexStart` on our secret, or connect on the
typed one). On `kexStart` (or right away on a typed secret) it calls `hello2` with:
- `uid`; `token`/`csrf` from `POST new_session` (our session: the new device posts with it);
- `sigBody`: the skeleton (`KeyProof` with `ExistingKey` = our signing key, sibkey, no new key):
  `LocalSigchainGuard` set, self reloaded, the next link of our chain (§5 item 3).

`CounterSign2(Hello2Res)`: rebuild the link from our skeleton plus `body.device` (parsed and
re-exported: `id`, `kid`, `name`, `status`, `type`; anything else dropped) and
`body.sibkey.kid`, with `body.sibkey.reverse_sig = null`; the reverse signature
(`body.sibkey.reverse_sig`, by `body.sibkey.kid`) must verify over exactly that JSON; put it
back and sign the whole with our device signing key (`SignJSON`, armored). Then
`didCounterSign2{sig: []byte(armored), ppsEncrypted: EncryptToString(msgpack(pps), nil) to
encryptionKey, pukBox: PrepareBoxForNewDevice(latest seed, receiver = encryptionKey, sender =
our encryption key), userEkBox if deviceEkKID is set}`. The new device posts `key/multi`
inside `didCounterSign2`; when it returns, the provisioner shows `ProvisionerSuccess(name,
type)`. Go never asks the user to confirm, and does not check the result on its chain. A
provisionee answering "protocol not found: keybase.1.Kex2Provisionee2" gets the V1 calls.

### 6.2 rustkeybase

Entry: Devices → *Add a device* → *Add a computer* / *Add a phone or tablet* (or *Create a
paper key*), and `kbcli add-device [computer|phone]`. Only a device of our own (not
paper-only mode) can add one. The app checks the key-storage secret below **before** it offers
the choice.

**Key-storage secret (LKS).** Go's provisionee needs `ppsEncrypted` (it derives its local key
storage from it and posts an LKS server half). Like Go's provisioner reading its secret store
(`NewPassphraseStreamLKSecOnly`, `passphrase_stream.go:77`; `getStoredPassphraseStream`,
`passphrase_login.go:324`), we send an **LKS-only** stream: 128 bytes, zero except
`stream[96..128]` = the LKS client half, with its generation. We keep that half and its
generation in the vault (`StoredDevice.lks`, zeroized in memory, never logged), from:
- the paper key that signed this one in: Go's paper provisioning (`loginProvision.paper`,
  `PaperProvisionEngine`) calls `fetchLKS` (`engine/common.go`): `GET passphrase/recover?kid=<the
  paper key's encryption KID>` (session required) → `ctext` (the client half sealed to that key,
  as the paper key's own `device/update` posted it, `PaperKeyGen`) and `passphrase_generation`;
  opened with the paper key's encryption key. Go fails the login without it; we log it and go
  on (the device then cannot add devices). Then the new device posts its own `device/update`
  as Go's `DeviceKeygen.pushLKS` does (after `key/multi`; fields as in §5.1);
- sign-up (`signup.md`);
- the device that signed this one in by kex2 (§5.1), or
- the Keybase password, entered once (*Enter your Keybase password*), as Go's passphrase
  login (`PassphraseLoginNoPrompt`): `GET getsalt {email_or_username, pdpka_login}` → `salt`
  (16 bytes hex), `login_session` (base64); `scrypt(password, salt, N=2^15, r=8, p=1,
  192 + 128 bytes)` (triplesec v3's `DeriveKey(extraLen)`), the stream being the last 128;
  `POST login {email_or_username, pdpka4, pdpka5}` where pdpka5/pdpka4 are `auth`
  statements (`computePDPKA`: `{body: {auth: {nonce: 16 random bytes hex, session:
  login_session}, key: {host, kid, username}, type: "auth", version: 1}, ctime, expire_in:
  86400, tag: "signature"}`) signed (NaclSigInfo, armored) by the Ed25519 keys whose seeds
  are `stream[32..64]` and `stream[0..32]`. Status 204 (`SCBadLoginPassword`) means a wrong
  password ("Invalid password. Server rejected login attempt."). On success the reply's `uid`
  must be ours and `me.basics.passphrase_generation` is the generation. Only the LKS half and
  that generation are stored; the password, the rest of the stream and the session the login
  made are dropped.

  Accounts with a random password (`GET user/has_random_pw` → `random_pw: true`, as Go's
  `LoadPassphraseStateFromRemote`; made by sign-up here, on a phone or by the official desktop
  app) have no password to enter. Since every login path above gives the secret, a device of
  such an account lacks it only if an older rustkeybase signed it in by paper key (it did not
  fetch it then), or if the login could not get it: `passphrase/recover` with the paper key
  failed, or the provisioner's LKS-only `pps` did not open. The login goes on without it (the
  device works otherwise) and the vault records `lks_fetch_failed`, cleared once the secret is
  kept. The app says which case it is (the device's row in Devices, Add a device) and points to adding the device from
  another device, or logging out and signing in again; `kbcli lks-recover` repairs it: first
  `passphrase/recover` with the device's own encryption KID (the server has it if the device
  ever posted `device/update`), else with a paper key's (phrase used once, wiped). Either then
  posts this device's own `device/update` if the server had no current copy for it, so it is
  found with its own key from then on. The password path does the same.

The stored generation is current if no device of the account has its LKS at a newer one: the
newest `passphrase_generation` of `key/fetch_private`'s devices (Go:
`SyncAndCheckIfOutdated` compares its own device's). A password change makes it stale; then the
password is asked again. We never provision with a stale one.

**Barriers.** Adding a device publishes keys (our per-user key, for a new device): it is
refused while a revocation of ours is unsettled (`revoke_barrier`), and from the counter
signature until the new device is on our chain it holds the key-publication read lock (the
same `publish_fence` as other publishers), so no revocation runs meanwhile. Our own device
must still be an active device of our Merkle-anchored chain.

**Flow.**
1. Start: check the above, make our phrase (V1Mobile for a phone, else V1Desktop), show it and
   its QR code, and accept the new device's phrase (checked as in §1).
2. `Channel::connect` (§4) up to 30 minutes. Then reload our chain, take a fresh Merkle root,
   `POST new_session`, build the skeleton (our `LinkArgs`: the same v1 link as paper-key
   provisioning, with no `device` and no `sibkey` section) and call `hello2` (2 minutes).
3. Check the answer (stricter than Go): `encryptionKey` a Curve25519 KID; `body.sibkey.kid` an
   Ed25519 KID; `body.device.id` a device id (16 bytes, last 0x18), `kid` = the sibkey,
   `name` a valid device name unused on the account (`CheckDeviceName`, no transform needed),
   `status` 1, `type` desktop or mobile; neither key nor the id already on the account. The
   link is rebuilt from our skeleton exactly as Go does and the reverse signature, by the
   sibkey, must be over it.
4. Ask the user: "Add <name> (computer/phone)?". No: close the channel. Yes: take the
   publication lock, reload our chain and require the tail to be the one the skeleton extends
   (else "start again"), then counter-sign (our device signing key), seal the LKS-only stream to
   the new encryption key from a throwaway key, box our latest per-user key seed (which must be
   the chain's latest generation) with our encryption key, and call `didCounterSign2` (no
   user EK box: rustkeybase keeps no user EK to share; the new device makes one). The new
   device posts with our session within 5 minutes.
5. Wait for our link (by id, at its seqno) on our **Merkle-anchored** chain, with the new
   sibkey and encryption subkey active for that device. If `didCounterSign2` failed or timed
   out, the chain is still checked a few times (it may have posted). Then pin and reload self.

Secrets (phrases, the password, the LKS half, session tokens) are never logged and are
zeroized after use. V1 provisionees (no `Kex2Provisionee2`) are refused as too old.

## 7. Timeouts

Go: 60 minutes for the whole exchange on both sides; each receive long-polls up to 5 s. As the
provisionee we wait up to 30 minutes for the other device, then up to the usual provisioning
bound for posting and the Merkle check. As the provisioner: 30 minutes to connect, 2 minutes
for `hello2`, then the user's confirmation (a rustkeybase provisionee waits 5 minutes for it),
5 minutes for `didCounterSign2`, then the Merkle check.
