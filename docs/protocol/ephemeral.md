# Exploding messages: ephemeral keys, V3/V4 boxes, pairwise MACs

Client-side spec of the official client's exploding messages (F6). Citations are relative to
`/home/user/src/keybase-client/go` unless they start with `shared/` (the official GUI).

## 1. Three key levels

| level | secret | DH key (`DeriveFromSecret(seed, reason)` then raw Curve25519) | signed by | boxed to |
|---|---|---|---|---|
| device EK | random 32-byte seed, never leaves the device | `Derived-Ephemeral-Device-NaCl-DH-1` | the device's signing key | nothing (kept locally) |
| user EK | random seed | `Derived-Ephemeral-User-NaCl-DH-1` | the user's **latest PUK** signing key | every active device EK of the user |
| team EK | random seed | `Derived-Ephemeral-Team-NaCl-DH-1` | the team's **latest PTK** signing key | the current user EK of every member |

`DeriveFromSecret(k, reason) = HMAC-SHA256(key = k, data = reason)` (`ephemeral/common.go:44-55`,
`libkb/constants.go:654-657`). A message body key is
`DeriveFromSecret(teamEK_seed, "Derived-Ephemeral-Team-NaCl-SecretBox-ExplodingChat-1")`.
Teambot EKs (`Derived-Ephemeral-Teambot-NaCl-DH-1`, derived from a team EK for a bot) are only
needed by bots and for messages addressed to restricted bots (F9; not implemented).

### 1.1 Statements (`ephemeral/{device,user,team}_ek.go`)

A statement is the JSON of `{"current_<kind>_ek_metadata": Metadata}` signed with
`SignToString` = a version-1 attached `NaclSigInfo` (base64 packet, plain Ed25519 over the JSON,
no prefix). Metadata (`protocol/keybase1/ephemeral.go`, JSON field order as Go marshals it):

```
device: {"device_ephemeral_dh_public": KID hex, "hash_meta": hex, "generation": n, "ctime": ms, "deviceCtime": 0}
user:   {"user_ephemeral_dh_public":   KID hex, "hash_meta": hex, "generation": n, "ctime": ms}
team:   {"team_ephemeral_dh_public":   KID hex, "hash_meta": hex, "generation": n, "ctime": ms}
```

`hash_meta` and `ctime` are those of a Merkle root fetched with `EphemeralKeyMerkleFreshness`
= 30 s (`libkb/constants.go:158`): `hash_meta = SHA256(payload_json)`, `ctime = root ctime * 1000`.
Readers do not re-check `hash_meta`; the ctime drives staleness (below). Generations start at 1
and increase by one per kind (per device for device EKs, per user, per team).

### 1.2 Boxes

`EncryptToString(seed, nil)` = a `NaclEncryptionInfo` packet (base64) from a fresh random sender
DH key to the recipient's EK DH KID. A box is opened with the recipient EK's DH key, and the
opened seed must derive the KID of the signed metadata (`team_ek.go:276-283`,
`user_ek_box_storage.go:203-210`).

## 2. Server endpoints (all session-authenticated; GET args are query strings, POST is a form)

| endpoint | args | reply |
|---|---|---|
| GET `user/device_eks` | – | `{sigs: [deviceStatementSig, ...]}`: the latest statement of each active device |
| POST `user/device_ek` | `sig`, `device_id` | – |
| GET `user/user_ek` | `uids` (comma list; one uid) | `{sigs: {uid: sig}}` |
| POST `user/user_ek` | `sig`, `boxes` = JSON `[{box, recipient_generation, recipient_device_id}]` | – |
| GET `user/user_ek_box` | `generation`, `recipient_device_id` | `{result: {box, device_ek_generation, sig} \| null}` |
| GET `team/team_ek` | `team_id` | `{sig: string \| null}` |
| GET `team/member_eks` | `team_id` | `{sigs: {uid: userStatementSig}}` |
| POST `team/team_ek` | `team_id`, `sig`, `boxes` = JSON `[{box, recipient_generation, recipient_uid}]` | – |
| GET `team/team_ek_box` | `team_id`, `generation` | `{result: {box, user_ek_generation, sig} \| null}` |

Retryable post errors (`libkb/errors.go:557-576`): 1007 `SCSigWrongKey`, 1008 `SCSigOldSeqno`,
2900–2903 (bad generation, unexpected/missing box, wrong number of keys). Human errors:
2906 device after EK, 2907 member after EK, 2908 device stale, 2909 user stale.

## 3. Verification rules

- **Device EK statements** (`device_ek.go:180-251`): each sig must verify and its signer must be
  the signing KID of one of *our own* non-revoked devices (from our Merkle-anchored sigchain); a
  sig from an unknown key fails the whole list (after one forced reload of ourselves). Statements
  whose `ctime` is `>= MaxEphemeralKeyStaleness` (38 days) older than the fresh root's ctime are
  skipped when boxing.
- **User EK statements** (`user_ek.go:325-370`): the signer must be the user's latest PUK signing
  KID (one forced reload on mismatch). Otherwise `wrongKID`: the user has no valid user EK (not
  boxed for; for ourselves a new one is needed). The parsed generation is still used to pick the
  next generation.
- **Team EK statements** (`team_ek.go:440-500`): the signer must be the team's latest PTK signing
  KID (one forced team reload on mismatch); `wrongKID` means a new team EK is needed.
- **Member statements** (`team_ek.go:510-590`): every uid the server lists must be a member of
  the (reloaded if needed) team at its current user version; its statement must pass the user EK
  rule; stale ones (38 days) are skipped. Members without a valid user EK get no box.
- **Fetched boxes** (`team/team_ek_box`, `user/user_ek_box`): Go only checks the attached
  statement's signature (any signer), that its generation is the requested one, and that the
  opened seed derives the signed KID. **rustkeybase additionally requires** the signer to be one
  of the team's PTK signing KIDs (any generation) resp. one of our PUK signing KIDs.
- Merkle freshness (S1): every keygen/staleness decision and every new statement uses a root that
  is at most 30 s old, fetched through the session's verified Merkle client (signature, skip
  pointers back to the stored root, persisted before use).

## 4. Lifecycle (`ephemeral/lib.go`, `common.go`)

Constants (`libkb/constants.go:740-752`): content lifetime 30 s … 7 days;
`EphemeralKeyGenInterval` = 1 day; `MaxEphemeralKeyStaleness` = 38 days;
`MinEphemeralKeyLifetime` = 7 days + 1 day = 8 days. Age = fresh root ctime − key ctime.

- `KeygenIfNeeded` (on start, hourly, and before any team EK use; serialized):
  1. a new device EK is needed if we have none, or our newest is `>= 1 day` old. Generation =
     our newest + 1, else the server's (`user/device_eks`) + 1. The seed is written to the
     (encrypted) store **before** posting; on a failed post it is deleted and the post retried
     once with the server's generation + 1.
  2. a new user EK is needed if our latest server statement is missing or `wrongKID`, if we cannot
     get its box/seed, or if it is `>= 1 day` old. Signed with our latest PUK; boxed for every
     non-stale device EK of our devices; our own box is stored after the post succeeds.
- `GetOrCreateLatestTeamEK(team)` (sending): cached latest generation for 5 minutes; else
  keygen-if-needed, then a new team EK is needed if the team's statement is missing or `wrongKID`,
  if we cannot open its box, or if it is `>= 1 day` old. Within the last hour before that (age in
  [23 h, 24 h)) Go publishes the next one in the background and keeps using the current one;
  rustkeybase publishes it in line but still sends with the current key if that fails. Publishing
  needs the team's latest PTK and every member's statement (§3); our box is stored after the post.
  Retried up to 5 times on retryable errors.
- `GetTeamEK(team, generation)` (reading): local box, else `team/team_ek_box`; then our user EK
  of `user_ek_generation` (local box, else `user/user_ek_box`), then our device EK of the user
  box's `device_ek_generation`. Missing or unopenable → "This exploding message is not
  available" (+ "because this device was created after the message was sent" when the message's
  ctime precedes our device's delegation).

### 4.1 Deletion (`*_storage.go: DeleteExpired`), run on start, hourly and after keygen

`now` = the fresh root's ctime (device EKs fall back to the local clock — and the key's local
creation time `deviceCtime` — when no root can be fetched, so deletion also happens offline).

- **Device EKs**: sort generations; for key *i* with ctime *c<sub>i</sub>*,
  `off1 = min(c_{i+1} − c_i, 38 d)` (38 d for the newest),
  `off2 = min(c_{i+2} − c_{i+1}, 38 d)` (38 d if there is no *i+2*);
  delete when `now − c_i >= 8 d + off1 + off2` (a device EK must outlive the user EK boxed to it).
- **User EK boxes**: as above with only `off1`.
- **Team EK boxes**: delete when `now − c >= 8 d`.
- Everything is deleted when the account's eldest seqno changes (reset), and with the vault on
  logout. Without its device EK a stored user/team EK box is useless, so deleting the device EK
  seed is what makes old exploding content unrecoverable on this device.

## 5. Messages (`chat/boxer.go`)

- **Header** `em` (`MsgEphemeralMetadata {l: lifetime seconds, g: team EK generation, u?:
  explodedBy}`) in both the signed header and the unsigned client header (compared for V3+).
- **Sending** (`GetEncryptionInfo` `:1484-1562`, `boxV2orV3orV4` `:1799-1890`): exploding text,
  attachment and flip messages, and edits/reactions of exploding messages (with the target's
  remaining lifetime, `sender.go:403-423`), are boxed as **V3**; the body is sealed with the team
  EK body key and `em.g` = the team EK generation. If the team has at most 100 members
  (`MaxTeamMembersForPairwiseMAC`), the message is **V4**: the header is signencrypted with the
  **dummy signing key** (Ed25519 of the all-zero seed; `verifyKey` = its KID) and
  `clientHeader.pm` maps every unrevoked device encryption KID (hex string) of every member
  (including our own devices and paper keys) to
  `HMAC-SHA256(DeriveFromSecret(crypto_box_beforenm(ourDeviceDH, recipientDH),
  "Derived-Chat-Pairwise-HMAC-SHA256-1"), headerHash)` (`makeOnePairwiseMAC` `:1748-1762`).
  The header hash is that of the sealed header (chat.md §4.4). Server error 2905
  (`SCEphemeralPairwiseMACsMissingUIDs`): reload the members and retry.
- **Receiving** (`unboxV2orV3orV4` `:855-1034`, `validatePairwiseMAC` `:753-815`): if `pm` is
  non-empty, V4 requires the dummy verify key; the MAC for our device encryption KID must exist
  (else "not authenticated for this device") and equal the MAC computed with our device DH secret
  and the *sender device's* encryption KID from the sender's verified sigchain; the key validated
  for the sender (revocation at ctime) is then that encryption KID, and `signEncryptOpen` still
  runs with the dummy key. Without `pm`, a dummy verify key is refused. The body (if present) is
  opened with the team EK body key of generation `em.g`.
- **Explosion time** (`protocol/chat1/extras.go:961-972`):
  `etime = rtime + min(l, l − (serverHeader.now − serverHeader.ctime))`, `rtime` = local receive
  time. The message is exploded when `etime <= now`, or when a verified DELETE targets it
  ("explode now": `explodedBy` = the deleter, `supersedes.go:41-62`). Exploded messages are not
  decrypted; they stay in the thread as an "EXPLODED" (or "EXPLODED BY x") ash line for 7 days
  past etime (`ShowExplosionLifetime`), then disappear. Exploding messages are never used as prev
  pointers of non-exploding messages (`CheckPrevPointersAndGetUnpreved`); exploding messages point
  to exploding and regular ones.

### 5.1 Retention policies that force exploding messages

- `RetentionPolicy` (`protocol/chat1/common.go:1798-1840`): `{typ, retain|expire|inherit|
  ephemeral: {age?}}`, `typ` 0 NONE, 1 RETAIN, 2 EXPIRE, 3 INHERIT, 4 EPHEMERAL; `age` is
  seconds. The inbox `Conversation` carries `convRetention` and `teamRetention` (server data,
  unsigned; Go trusts them too). They can only make what we send explode sooner.
- Policy in effect (`chat/utils/utils.go: EphemeralLifetimeFromConv`): the conversation's unless
  absent or INHERIT, else the team's. Only EPHEMERAL forces a lifetime, and only in topic types
  with `EphemeralRequired` (chat; not dev, KBFS edits or emoji).
- Sender (`chat/sender.go: Prepare` `:895-921`): a TEXT, ATTACHMENT or FLIP
  (`IsEphemeralNonSupersederType`) without ephemeral metadata gets `{l: policy age}`; one with a
  timer keeps it (Go does not shorten it; the official GUI only offers shorter ones and sends
  `min(chosen, policy)`). EDIT, REACTION, ATTACHMENTUPLOADED, UNFURL take the target's remaining
  lifetime (or none) whatever the policy. A non-exploding send into such a conversation is
  refused by the server with 2519.
- Pushes: `chat.convretention` (`SetConvRetentionUpdate {inboxVers, convID, policy}`) and
  `chat.teamretention` (`SetTeamRetentionUpdate {inboxVers, teamID, policy}`); the setter also
  posts a CHANGERETENTION system message (into the conversation, or into #general for a team).
- Official GUI: `getEffectiveRetentionPolicy` (INHERIT → team's); the composer's
  `explodingModeSeconds = min(explodingMode || ∞, policy)`; the picker lists the policy as
  "`<title>` (Chat policy)" in place of "Never explode", plus shorter lifetimes
  (`set-explode-popup/hooks.tsx`); the thread top shows `makeRetentionNotice`
  (`retention-notice.tsx`): "Messages in this {channel|chat} will explode after X." / "will
  auto-delete after X." / "… after X, the team default." (inherited; "." in small teams).

rustkeybase (`crates/kbcore/src/chat/retention.rs`): `Retention::effective`/`forced_lifetime`;
the client's `post` applies `send_lifetime` = min(chosen, forced) to texts and replies (also
`kbcli send/say` with a vault); `chat::send_with` refuses anything that would outlive the policy;
attachments are refused before the upload, and paper-key-only mode refuses with an explanation;
the policy known locally is checked again right before boxing, and a send is prepared again if
it tightened meanwhile; a retry (same outbox id) never explodes later than an earlier attempt was
prepared to, even if the policy relaxed; on a server rejection (e.g. 2519 after a policy change
we missed) the conversation is refetched and the send retried once. The GUI keeps an explicit
timer as chosen (the policy caps it); "(Chat policy)" clears it. Both pushes refetch the affected conversations (for a team, every
loaded channel of it).

## 6. Official UI (`shared/chat/conversation/...`)

- Composer: a timer button (`iconfont-timer`) opens the lifetime picker: 30 seconds, 5 minutes,
  60 minutes, 6 hours, 24 hours, 3 days, 7 days, Never explode (turn off). When set, the button
  shows the short duration (`formatDurationShort`: `30s`, `5m`, `1h`, `6h`, `1d`, `3d`, `7d`),
  the input gets a dark (exploding) style and the hint "Write an exploding message"
  (`input-area/normal2/index.tsx:29-38`, `set-explode-popup/hooks.tsx`).
- Message: a round 20 px countdown badge (`exploding-meta.tsx`) with `formatDurationShort(etime −
  now)` in white bold 9 px text, black, red in the last minute; at etime a "boom" icon, then the
  ash line "EXPLODED" / "EXPLODED BY username" in place of the content
  (`exploding-height-retainer/index.desktop.tsx`).

## 7. rustkeybase

- `crates/kbcore/src/ephemeral.rs`: statements, boxes, the vault-stored `EkVault` (device EK
  seeds, our user EK boxes, our team EK boxes), keygen, team EK get/create, deletion.
- `crates/kbcore/src/chat.rs`: V3/V4 unbox with team EK and pairwise MACs, explosion times,
  V3/V4 boxing (`send_with`).
- Paper-only mode has no device of its own, hence no device EKs: exploding messages can be
  neither sent nor read (the UI explains it).
