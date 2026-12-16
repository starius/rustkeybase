# Revoked devices and the messages they sent

The question: if a device is revoked, can the messages it sent still be decrypted — also by a
device added after the revocation? Citations are relative to `/home/user/src/keybase-client/go`
unless they start with `shared/` (the official GUI) or `crates/` (rustkeybase).

**Short answer.** Yes for regular messages: they stay readable on every device of every member,
old and new, and are labeled as sent from a since-revoked device. Exploding messages can only
be read on devices that existed when they were sent, revocation or not.

## 1. Why revocation does not make messages unreadable

A chat message is encrypted with a key of the conversation's team (regular messages: the team's
chat key of a generation, derived from the per-team key; exploding messages: the team EK of a
generation, docs/protocol/ephemeral.md). The sender's **device** key only **signs** the message
(or, for V4 exploding messages, authenticates it with pairwise MACs from its encryption key).
Revoking the sender device rotates the sender's per-user key, and the teams then rotate their
keys (CLKR), but old generations stay available to all members' current per-user keys (each
team key box chain, the `prev` boxes). Readers need only the team key of the message's
generation, which they still have. So revocation changes the **validity of the signature**, not
the ability to decrypt.

## 2. How the signature of a since-revoked device is judged

Go (`chat/boxer.go`):
- `ValidSenderKey(sender, key, ctime)` (`:2112-2174`) looks the key up in the sender's UPAK
  (`CheckKIDForUID`, `libkb/upak.go:checkKIDKeybase`): `revokedAt` is the revoking link's ctime
  (`key.Base.Revocation.Time`, ms; its Merkle seqno is carried along but not compared).
  - key not found → permanent error "sender key not found";
  - key revoked **at or before** the message's ctime (`!revokedAt.After(ctime)`) → permanent
    error "key invalid for sender at message ctime": the message is shown as an error, not its
    text;
  - key revoked **after** ctime → valid; `SenderDeviceRevokedAt` is set;
  - key of a past incarnation (account reset) → "deleted": `revokedAt = 0`, valid but labeled.
- The ctime is the **server's** (`ServerHeader.Ctime`): a colluding server could backdate a
  message signed with a stolen, revoked key (Go's own comment, `:2113`). The message's signed
  Merkle root is checked against the server header (`:1174-1180`) but not against the revocation.
- Label: the CLI prints `name(!)` and "Note: Messages with (!) next to the sender were sent from a
  device that is now revoked." (`chatrender/chat_cli_rendering.go:381, 446, 656`); the GUI shows
  an `iconfont-rip` icon with the tooltip "Revoked device"
  (`shared/chat/conversation/messages/wrapper/wrapper.tsx:452-456`, from
  `senderDeviceRevokedAt`, `shared/constants/chat2/message.tsx:828`).
- Go's local message store keeps `SenderDeviceRevokedAt` as computed when the message was first
  unboxed; it is recomputed only for messages whose check was skipped (`ResolveSkippedUnboxed`,
  `:821-840`). A device that unboxed a message **before** the revocation keeps showing it
  without the label.

rustkeybase (`crates/kbcore/src/chat.rs:check_sender_key`): the same rule on our verified
sigchain: a key revoked at or before the server ctime (`revoked_at` seconds × 1000 `<=` ctime)
fails with "key invalid for sender at message ctime"; revoked later sets `revoked_later`, shown
as the warning "sent from a device that has since been revoked" (thread, snippets: the content
is replaced by "[message with a verification warning]" in notifications and previews). Cached
messages get the flag again when their senders are reloaded (`client/cached.rs`, cache.md
"Verification"), so unlike Go a message read before the revocation is labeled afterwards too.
Past incarnations: accepted with a warning, but a key revoked before ctime within that
incarnation is refused (Go accepts any key of a past incarnation).

## 3. Exploding messages and devices added later

Go: the body key is the team EK of generation `em.g`, boxed to the members' **user EKs** of that
time, which are boxed to the **device EKs** of the devices that existed then
(ephemeral.md §1). A device added later gets at most the current user EK (kex2 `userEkBox`;
paper-key provisioning gets none) and can open neither older user EK generations nor, for small
teams (V4, ≤ 100 members), a pairwise MAC — the MACs are made for the devices that existed at
send time (`validatePairwiseMAC`). It shows "This exploding message is not available because
this device was created after the message was sent" (`ephemeral/errors.go:83-87`,
`deviceProvisionedAfterContentCreation`). This is by design (forward secrecy) and independent of
whether the **sender's** device was revoked since. rustkeybase does the same
(`chat.rs:EkKeys::unavailable`, same text), and marks the placeholder "not verified: it could
not be opened on this device".

## 4. Live check (2026-12-16)

rkbb249306 got a throwaway rustkeybase device `rev-b-37d835` (kbcli, paper key), sent a regular
and an exploding (7 d) message to the 1:1 with rkba249306 (#161, #162), and the device was
revoked by id from B's official CLI device. Then the 1:1 was read:

| reader | #161 regular | #162 exploding | label |
|---|---|---|---|
| rkba, rustkeybase device `rustkeybase-test` (vault copy; existed at send time) | plaintext | plaintext (explodes in 6 d) | "sent from a device that has since been revoked" on both |
| rkba, new rustkeybase device `rev-a-37d835`, provisioned by paper key **after** the revocation | plaintext | "This exploding message is not available because this device was created after the message was sent" | #161: revoked-device warning; #162: "not verified: it could not be opened on this device" (no sender shown) |
| rkba, official CLI `cli-a` (service started after the revocation) | plaintext | plaintext | `rkbb249306(...)` (the `(!)` mark) and the "Note: Messages with (!) …" line |
| rkbb, official CLI `cli-b` (had unboxed both before the revocation) | plaintext | plaintext | none (Go's stored flag, §2) |

`rev-a-37d835` was revoked afterwards. A device made after the revocation thus reads the
revoked device's regular messages (labeled), and no device made after an exploding message can
read it.

## 5. Differences from Go

- Stricter: cached messages are relabeled when the sender's device is revoked later (Go keeps
  the flag from the first unbox); past-incarnation keys revoked before ctime are refused.
- Cosmetic: a message we cannot unbox (e.g. an unavailable exploding message) is shown without
  its sender; Go shows the sender and device from the unauthenticated outer client header
  (`makeErrorMessage`, `boxer.go:119-124`).
- Same trust in the server's ctime as Go; neither binds the revocation cutoff to the message's
  signed Merkle root.
