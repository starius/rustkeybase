# Device-to-device provisioning (kex2): implementation spec

How a new device is signed in by one of the user's existing devices, with a secret phrase (or
its QR code) shown on one device and entered on the other. Extracted from the upstream Go
client: `go/kex2/` (transport and protocol driver), `go/libkb/kex2_secret.go`,
`go/libkb/kex2_router.go`, `go/engine/kex2_provisionee.go`, `go/engine/kex2_provisioner.go`,
`go/engine/login_provision.go` (`deviceWithType`), `go/engine/device_add.go`, the protocol
files `protocol/keybase1/kex2provisionee{,2}.go`, `kex2provisioner.go`, and the GUI in
`shared/provision/code-page/`. Implemented in `crates/kbcore/src/kex2.rs` (transport, phrase,
RPC) and `crates/kbcore/src/kex2/provisionee.rs` (the new-device side).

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
  paper-key provisioning, and like F2 we post no LKS server half and no device EK (`deviceEkKID`
  is empty; our ephemeral-key machinery makes the device EK after login). We do open it and keep
  only its LKS part (`stream[96..128]`, the LKS client half, which is all an LKS-only stream from
  Go's secret store holds) and its generation, in the vault with the device keys, for a future
  provisioner role (§6). A pps that does not open or is malformed (not 128 bytes, generation < 1,
  all-zero LKS part) is not kept; the login goes on. It is never logged.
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

## 6. The provisioner (not implemented)

X must send its user's passphrase stream (`DeviceAdd` → `GetPassphraseStreamStored`): the official
provisionee derives its local key storage from it and posts an LKS server half and client-half
recovery for it. The full stream is not needed: Go itself sends an LKS-only stream (zeros except
`stream[96..128]` = the LKS client half, plus its generation) when it reads the stream from its
secret store (`NewPassphraseStreamLKSecOnly`, `libkb/passphrase_stream.go:77`;
`getStoredPassphraseStream`, `libkb/passphrase_login.go:324`), and the provisionee only uses that
part (`pushLKSServerHalf`).

What we have: a device signed in by kex2 keeps the LKS client half and generation that X sent
(`StoredDevice.lks` in the vault, zeroized in memory, never logged).

What is left for "Add a device" from rustkeybase:
- the provisioner state machine: `hello2` with a skeleton sibkey link and our session token,
  check Y's reverse signature, counter-sign, box our latest PUK seed to Y, seal the LKS-only
  stream to Y's encryption key (`ppsEncrypted`), and the user EK box if we have one;
- keeping the LKS material current: a passphrase change bumps the generation, after which the
  stored half is stale (Go: `ClearPassphraseStreamCacheIfOutdated`); refuse to provision with a
  generation older than the account's current one;
- devices without LKS material (paper-key-provisioned ones, or kex2 ones whose X sent none)
  first need it, e.g. by asking for the Keybase password once and running the passphrase login
  (pdpka) to check it, then deriving the stream.

Until then "Add a device" is left to an official client.

## 7. Timeouts

Go: 60 minutes for the whole exchange on both sides; each receive long-polls up to 5 s. We wait
up to 30 minutes for the other device, then up to the usual provisioning bound for posting and
the Merkle check.
