# Creating an account (sign-up) and paper keys: implementation spec

How the official client creates a Keybase account and a paper key, and how rustkeybase does
the same. Extracted from the upstream Go client: `go/engine/signup.go`, `signup_join.go`,
`device_wrap.go`, `device_keygen.go`, `paperkey_primary.go`, `paperkey_gen.go`,
`go/libkb/delegatekey.go`, `delegatorAggregator.go`, `kbsig.go` (`KeyProof2`,
`ProofMetadata.ToJSON2`, `PerUserKeyProofReverseSigned`), `lksec.go`, `post.go`
(`PostDeviceLKS`, `GetInvitationCode`, `CheckInvitationCode`), `paperkey_phrase.go`,
`secwords.go`, `kbun/username.go`, `go/service/signup.go`, `go/client/cmd_signup.go`,
`go/client/ui.go` (`DisplayPrimaryPaperKey`), and the desktop GUI: `shared/signup/`
(`username.tsx`, `device-name.tsx`, `email.tsx`, `routes.tsx`), `shared/constants/signup/`,
`shared/devices/paper-key.tsx`, `shared/people/todo.tsx`. Checked against the sigchains of the
test accounts (made by the official 6.6.3 CLI). Implemented in `crates/kbcore/src/signup.rs`,
`crates/kbcore/src/client/signup.rs`, `crates/kbgui/src/app/signup.rs`,
`crates/kbgui/src/view/signup.rs` and `kbcli signup` / `kbcli paperkey`.

## 1. The official flows

### 1.1 Desktop GUI (`shared/signup`, `constants/signup`)

1. The login screen offers *Create an account*. `requestAutoInvite`: logs out if logged in,
   then `GET invitation_bypass_request` (no session) → `invitation_id`, then
   `GET invitation/check?invitation_id=…`. If no code can be had the GUI shows an error page
   (invite request, which "shouldn't ever be used").
2. **Username** (`username.tsx`): "Create account", "Pick a username" (max 16 characters),
   "Your username is unique and can not be changed in the future.", and a checkbox *I accept
   the Keybase Acceptable Use Policy* (link `https://keybase.io/docs/acceptable-use-policy`);
   *Continue* is disabled until it is checked. Local checks (`isValidUsername`): no blanks or
   spaces, no periods, no leading underscore, no double underscore. On *Continue*:
   `signup.checkUsernameAvailable` = `GET user/username_available?username=` (no session) →
   `{available, reason}`; reasons map to (`service/signup.go`):
   `invalid` → "Usernames must be 2-16 characters long, and can use letters, numbers, and
   underscores." (`SCBadUsername` 243); `user` → taken (701): the GUI shows a banner "Sorry,
   this username is already taken. Did you mean to log in as X?" (link to login);
   `reserved` (710) → "This username is reserved by the Keybase team, possibly for your
   organization. Contact reservations@keybase.io to claim it."; `user_deleted` (3221) → "This
   username has been deleted! Please pick another one."; `team` (711) → "This username is
   already taken. Please pick another one."; anything else → "This username is not available."
   The check runs on *Continue*, not per keystroke.
3. **Device name** (`device-name.tsx`): "Name this computer", default from
   `defaultDevicename` ("Linux Device" on Linux), the same rules as provisioning
   (`CheckDeviceName`, 3–64 normalized characters), "Your device name will be public and can
   not be changed in the future." On *Continue*: `deviceCheckDeviceNameFormat`, then sign-up.
4. **Sign-up** RPC with `{deviceType: desktop, email: "", genPaper: false, genPGPBatch: false,
   inviteCode, passphrase: "", randomPw: true, skipGPG: true, skipMail: true,
   storeSecret: true, username, verifyEmail: true, botToken: ""}`. No passphrase is asked:
   the account gets a **random password** nobody knows. No email is asked (the post-sign-up
   email and phone screens exist but nothing navigates to them any more). No captcha or bot
   check exists anywhere in the client.
5. Into the app. The GUI no longer shows a paper key at sign-up (`'keybase.1.loginUi.
   displayPrimaryPaperKey': () => {}`, "We dont show the paperkey anymore"). Instead the
   People tab shows a todo that cannot be dismissed: *Create a paper key* — "Please make a
   paper key. Unlike your account password, paper keys can provision new devices and recover
   data, for ultimate safety." It opens Devices → Add → paper key.
6. **Paper key page** (`devices/paper-key.tsx`, `loginPaperKey` RPC → `PaperKey` engine):
   "Paper key generated!", "Here is your unique paper key, it will allow you to perform
   important Keybase tasks in the future. This is the only time you'll see this so be sure to
   write it down.", the phrase, a checkbox *Yes, I wrote this down.* and *Done*, enabled only
   once checked.

### 1.2 CLI (`keybase signup`, `cmd_signup.go`)

Asks for an invite code only if the bypass request fails, then email (optional with
`--no-email`), username, passphrase (or `--no-passphrase` for a random one) and device name;
`genPaper` is on by default (`--skip-paperkey` in batch mode). The paper key is shown with
"IMPORTANT: PAPER KEY GENERATION … This is a private key. 1. you must write it down 2. the
first two words are a public label 3. it can be used to recover data 4. it can provision new
keys/devices, so put it in your wallet 5. just like any other device, it'll be
revokable/replaceable if you lose it … Write it down....now!" and "Have you written down the
above paper key?" is asked until answered yes.

### 1.3 The engine (`SignupEngine.Run`)

1. `genPassphraseStream`: with `randomPw`, the password is `base64(16 random bytes)`; a
   16-byte random salt; `StretchPassphrase` = scrypt(password, salt, N=2^15, r=8, p=1) past
   triplesec v3's 192 bytes of keys: a 128-byte stream `pwh | eddsa | dh | lks`
   (`passphrase.rs::stretch`). `pdpka5_kid` = KID of the Ed25519 key with seed `eddsa`.
2. `SignupJoinEngine.Post`: `POST signup` (no session), form fields: `salt` (hex), `pwh`
   (hex `stream[0..32]`), `random_pw` (`1`), `username`, `invitation_id`, `pwh_version`
   (`3`), `skip_mail`, `pdpka5_kid`, `platform` (`runtime.GOOS`: `linux`), `verify_email`,
   and `email` or `no_email=1`. Reply: `uid`, `session`, `csrf_token`,
   `me.basics.passphrase_generation`. `CheckUIDAgainstUsername`: the uid must be
   `sha256(lowercase(username))[0..15] || 0x19` (`user::uid_from_username`).
3. `registerDevice` → `DeviceWrap` (desktop, `IsEldest`) → `DeviceKeygen`: fresh Ed25519
   signing key and Curve25519 encryption key, a new device id (15 random bytes || 0x18), an
   LKS server half (32 random bytes), and a per-user key seed (32 random bytes, generation 1).
   `Push` posts **one `key/multi`** (`DelegatorAggregator`) with the session from step 2:
   - seqno 1, `eldest` link signed by the new signing key itself: `body.key` without
     `eldest_kid`; `body.device = {id, kid: signing KID, name, status: 1, type: "desktop"}`;
     no type section; `prev: null`. Its `sigs[]` item: `{sig, sig_id_base, sig_id_short,
     type: "eldest", is_remote_proof: "0", public_key, is_primary: "1", new_eldest: "1",
     signing_kid}` (no `eldest_kid`).
   - seqno 2, `subkey` link signed by the signing key: `body.key.eldest_kid` = signing KID,
     `body.subkey = {kid: encryption KID, parent_kid: signing KID}`, `body.device = {id, kid:
     encryption KID, status: 1}`.
   - seqno 3, `per_user_key` link signed by the signing key: `body.per_user_key =
     {encryption_kid, generation: 1, reverse_sig, signing_kid}` where the reverse signature is
     by the PUK signing key over the link with `reverse_sig: null`; `sigs[]` item `{sig,
     signing_kid, type: "per_user_key", public_keys: {signing, encryption}}`.
   - `per_user_key: {boxes: [{box, generation: 1, receiver_kid: encryption KID}],
     generation: 1}`: the seed sealed by the device encryption key to itself.
   - Every link: `body.merkle_root` (the latest root), `body.version: 1`, `client`, `ctime`,
     `expire_in: 504576000`, `tag: "signature"`; the same layout as provisioning
     (`auth-keys.md` §3.3), confirmed against the official links of `rkba249306`/`rkbc249306`.
   Then `MerkleCheckPostedUserSig` (seqno 3), then `pushLKS`: `POST device/update {device_id,
   type: "desktop", lks_server_half (hex), ppgen, lks_client_half: the LKS client half
   (`stream[96..128]`) sealed to the device encryption key from a throwaway key
   (`EncryptToString(clientHalf, nil)`), kid: encryption KID, platform}`.
   On failure Go stores the password hash/EdDSA part of the stream in its secret store
   (`storeSecretForRecovery`) so the account can be logged into and finished later.
4. With `storeSecret` and a random password, the LKS secret goes to the OS secret store (the
   password is forgotten). No device ephemeral key is made here (the ephemeral key
   background task makes the device EK and user EK later, as for any device).
5. `genPaperKeys` unless `SkipPaper` (the desktop GUI skips it; the CLI does not), see §1.4.
   A failure here is only a warning: the account and device stand.

### 1.4 Paper key (`PaperKeyPrimary` → `PaperKeyGen`)

- Phrase (`MakePaperKeyPhrase(PaperKeyVersion=0)`): `SecWordList(117 + 22 + 4 bits)` =
  ceil(143 / 11) = **13 words** drawn uniformly from the BIP-0039 list; the whole list is
  redrawn until `sha256(last word)[31] & 0x0f == 0` (version 0; up to 1000 tries). The name
  of the paper device is the first two words ("visit clever" in `rkba249306`'s chain).
- Keys: `scrypt(phrase, salt = "", N=2^15, r=8, p=1, 128 bytes)`; Ed25519 seed = bytes
  32..64, Curve25519 secret = bytes 64..96 (`crypto.rs::derive_paper_keys`).
- `PostDeviceLKS` first: `device/update {device_id: new paper device id, type: "backup",
  lks_server_half: 32 zero bytes (hex), ppgen, lks_client_half: the LKS client half sealed to
  the paper encryption key, kid: paper encryption KID, platform}`. The client half comes from
  the cached passphrase stream or the secret store (else the password is asked).
- Then one `key/multi`: a `sibkey` link signed by **this device** (with the paper signing
  key's reverse signature; `device = {id, kid, name: "<word1> <word2>", status: 1, type:
  "backup"}`), a `subkey` link signed by the paper signing key, and the latest per-user key
  seed boxed by our encryption key for the paper encryption key. Then the phrase is shown.

## 2. rustkeybase

### 2.1 What matches Go

- The same requests and arguments as the official desktop GUI (§1.1 step 4: random
  password, no email in the GUI, `skip_mail=1`, `verify_email=1`, `platform=linux`), the
  same invitation bypass and check, the same username checker (`kbun.CheckUsername`:
  `^(?:[a-zA-Z0-9]+_?)+$`, 2–16 characters, plus the GUI's messages) and availability
  endpoint with the official messages, the same device-name rules, the same eldest,
  subkey and per-user-key links in one `key/multi`, the same `device/update` LKS posts for the
  device and for the paper key, the same paper-key phrase, name and links.
- Like Go with `storeSecret`, the LKS client half (`stream[96..128]`) and the passphrase
  generation stay on this computer: in the vault (`StoredDevice.lks`), as for a device
  signed in by kex2. So "Add a device" works for the new account (whose password nobody
  knows) exactly as from the official app. The rest of the stream and the password are
  dropped once the account is finished.

### 2.2 What we do differently, and why

- **Keys in the vault before anything is sent.** The device keys, the per-user key seed and
  the passphrase stream (needed to log in again if the account is created but its keys are
  not posted) are written to the vault as a *pending sign-up* before `POST signup`. Go only
  stores the recovery stream after a failure (and nothing if it crashes before that).
- **Nothing half-done is left behind.** The pending sign-up records its step before each
  request (`Staged` → `Joined` → `KeysSent` → `LksSent`). After an interruption the next start
  (or *Retry*) settles it:
  - `Staged` (nothing sent): discarded, the vault is empty again ("start over").
  - `Joined` (`POST signup` may have been sent, our keys not): `GET user/lookup?username=…`
    (`getsalt` is no use: it answers with a made-up salt for unknown names). No such user →
    post `signup` again with the same salt and password hash (a fresh invitation). The user
    exists with another salt → somebody else has the name: discarded (no key of ours was
    ever sent). Our salt → continue below. If that *retried* `signup` is refused (e.g.
    "username taken"), nothing is discarded: the first request may have created the account
    after the lookup, so the next attempt looks it up again (only a refusal of the very first
    `signup` discards the keys).
  - From `Joined` on, with our salt: log in as Go's passphrase login does (`getsalt` for a
    login session, `login` with `pdpka4/5` from the stored stream) for a session, then look at
    the **Merkle-anchored** sigchain: our device there → finish; no links → post our
    `key/multi` (rebuilt on a fresh Merkle root, same keys and seed; the server refuses it if
    any link exists).
  - From `KeysSent` on, unanchored answers never discard anything: the keys are dropped only
    if the Merkle-anchored chain holds another link at seqno 1 (ours can then never be added).
    Otherwise they stay pending, and the app keeps saying so.
  - Then `device/update` (LKS), retried until it succeeds.
  Only then is the device marked provisioned and the recovery stream, seed and server half
  wiped from the vault.
- **Verified afterwards like a provisioned login.** After `key/multi` we poll our
  **Merkle-anchored** sigchain until it shows our device's sibkey and subkey active and the
  per-user-key link we made at seqno 3 (`wait_for_link`), with the eldest key equal to our
  signing key and the uid equal to the username's hash; then `login_device_with` (sesscheck,
  per-user key fetched and checked against the chain). The eldest KID is pinned.
- **Paper key during the flow.** The desktop GUI skips it and nags later; the CLI makes one
  at sign-up. We follow the CLI's recommendation inside the GUI flow: after the account is
  created, a *Create a paper key* step explains why ("it's the only way to get back into your
  account if you lose this computer") and makes it, shows the phrase once with the CLI's
  instructions, and *Continue* stays disabled until *Yes, I wrote this down.* is checked (as
  the official paper-key page). *Skip for now* is allowed (the official GUI and `keybase
  signup --skip-paperkey` both allow no paper key) but asks again with a strong warning.
  Until the step is confirmed or skipped, the vault records it (`paper_prompt`), so after a
  restart, or a sign-up finished at the next unlock, the app opens on that step again (a
  paper key made but not confirmed then stays on the account: revoke it if it was not
  written down). `kbcli paperkey` also completes it after successfully writing and
  flushing the phrase.
  A paper key can later be made from Devices → Add a device → *Create a paper key*.
- **Paper key safety.** The phrase is shown only after its keys are on our Merkle-anchored
  chain; it is never written to the vault, the log or anywhere else, lives only in
  zeroizing memory, and is wiped when the page closes. Before posting `key/multi`, the
  vault records the new device ID in `unconfirmed_paper_keys`. Sign-out ignores that
  backup until the user confirms saving its phrase. Skipping the step, failing to reload,
  or restarting the app leaves the ID unconfirmed. A name collision with an existing
  device is redrawn (Go does not check). It needs the stored LKS secret (current
  generation), as Go needs the passphrase stream; without it we say how to get it
  (as for adding a device).
- **No email in the GUI** (as the official GUI). `kbcli signup` takes an optional `KB_EMAIL`
  (as `keybase signup --email`); without one `no_email=1` is sent.
- **No `user/username_available` per keystroke storm**: the GUI checks availability
  250 ms after typing stops and again on *Continue* (the official GUI only on *Continue*).
- No PGP (`skipGPG`, `genPGPBatch: false`), no Stellar wallet creation
  (`CreateWalletSoft`), no push-notification prompt.

### 2.3 What sign-up sends

To `keybase.io` only: the username, the invitation code the server handed out, the random
password's salt and hash (`pwh`) and PDPKA5 KID (they let only the holder of the stream log in
with a password, which nobody knows), the platform (`linux`), optionally an email (kbcli only),
then the signed links (public keys, device id and name), the per-user key seed sealed to our
own encryption key, and the LKS server half with the LKS client half sealed to our own
encryption key (as every official device does). The password itself never leaves the
computer and is dropped right after it is stretched.

### 2.4 Logging

Fixed messages only (`crate::log::failed` with error kinds); never usernames, emails,
passwords, streams, seeds or paper-key phrases.
