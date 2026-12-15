# Roadmap after v1: parity with the official client

Order: F1 → S1 → F2 → F3 → F4 → F5 → F6 → F7 → F8 → F9 → S2 → S3 → S4. User-visible work comes first, except that S1 (Merkle) and the team-key safety items must land before any feature that writes key material for other users or devices (F2, F3, F5). Each batch is one or more commits, and Codex reviews each before the next batch starts. Every batch is live-tested against the test accounts and the official CLI.

## Features (user-visible)
- **F1: everyday chat**
  - Fix the scroll-to-top after sending.
  - Markdown rendering like the official client: `*bold*`, `_italic_`, `~strike~`, `` `code` ``, fenced code blocks, `> quote`, links, @mentions, #channels, `:emoji:` shortcodes.
  - Edit your own messages (message menu, and Up-arrow edits the last one), delete your own messages, add and remove reactions (emoji picker), and reply-to (quoted parent).
  - Older history paging on scroll-up.
  - Typing indicators (send and show).
  - Unread counts and the badge in the tab bar.
  - Desktop notifications for new messages (cross-platform crate; must also work through the Qubes notification proxy). Notifications leave the vault boundary, so there is a privacy setting from day one: full preview, sender only, or no notifications. Nothing is notified while locked, and the default is sender only.
- **F2: proper device provisioning.** At login, name a new device. It is provisioned with the paper key: sibkey with reverse sig, subkey, and a PUK box for the new device. The device's secret keys live in the vault, and once provisioning succeeds the bootstrap paper phrase is removed from the vault. Paper-key-only mode is reachable only by explicitly choosing it and re-entering the phrase, so a device revocation cannot be silently bypassed. This is a prerequisite for exploding messages.
- **F3: new conversations** (done). User search; start a 1:1 or group conversation (implicit-team creation plus `newConversationRemote2`), including with users we have never talked to.
- **F4: attachments.** Upload through a file picker, drag and drop, or paste; download and save. Inline image and video thumbnails and previews. Encryption follows the official attachment scheme (signencrypt chunks, S3 params from the server).
- **F5: teams and channels** (done, except pinned messages, which are out of scope). Browse and join or leave channels, create channels, and create teams. Manage members (add, remove with team-key rotation, change role). Show the team description and headline. Mute, hide or unhide, and leave conversations.
- **F6: exploding messages** (done). Read and send them: device, user and team ephemeral keys, plus a countdown in the UI. Requires S1 freshness, V4 pairwise-MAC authentication, EK rotation and deletion persisted in the vault, and removal of expired plaintext across restarts and offline periods.
- **F7: people and profile panel** (done). Profile with bio and identity proofs, checked lazily in the background so a slow or failed proof never blocks anything. Follow and unfollow, which needs S2's checked identity snapshot and an explicit confirmation. Device list and device revocation, including PUK rotation and reboxing, plus a new user EK. Settings: change password, log out, theme, notification preferences.
- **F8: search.** In-conversation search over the messages loaded in memory, plus server-side paging back through history.
- **F9: bots.** Show bot messages with the "bot" label as in the official client (bot members and restricted bots). Interact with bots: commands and the advertised command list in the composer. Read messages encrypted with bot keys where we are entitled to. Running bots ourselves is out of scope.

## Security (under the hood)
- **S1: Merkle tree verification and team-key safety.** Check the root signature against Keybase's pinned key, verify paths for users and teams (including the hidden-chain tail), and apply freshness rules. The team-key items pulled forward from S4 are hidden-chain ratchets, recipient checks before boxing keys to anyone, and PTK rotation when a member is removed. This replaces pin-on-first-use as the primary anchor; the pins remain as defence in depth.
- **S2: Identify** (done). Remote proof checking (as in pvl) with caching and tracking statements, matching the official guarantees. It runs off the critical path.
- **S3: Legacy and edge cases.** V1 messages, KBFS-keyed (pre-team) conversations, public chats, subteams, conflicted implicit teams, reset users (older incarnations).
  - Done: V1 messages (byte-exact go-codec header re-encoding, checked against Go's canned vectors); KBFS-upgraded conversations (`IMPTEAMUPGRADE`, the team's `legacy_tlf_upgrade` keysets checked against the chain's hash); public chats (read and post); messages from earlier incarnations (accepted, with a warning); reset members (inbox "reset" meta, the official notice in place of the composer) and conversations closed by a reset; exploding messages without a key show their authenticated sender; all `MessageSystem` variants with the official wording.
  - Subteams (done): chains verified against their ancestors (head signed by a parent admin, name bound to the parent's `new_subteam`, implicit admins with happens-before proofs against historical Merkle roots); chat for members; member changes by explicit and implicit admins (rotations boxed for implicit admins); subteams listed in the team panel. Left: creating, renaming and deleting subteams; granting admin in a team with subteams (needs boxes for every descendant's implicit admins).
  - Conflicted implicit teams (done): read and shown with the official "(conflicted copy YYYY-MM-DD #N)" suffix; never created.
  - Left: pure KBFS conversations, public KBFS-upgraded conversations, "Let them in" (re-adding a reset member to the implicit team).
- **S4: Audits** (done, except automatic rotation). Team Merkle audits (`teams/audit.go`: pre- and post-probes of the team's leaf at random historical roots) and box audits (`teams/box_audit.go`: members' per-user keys since the latest rotation), in the background after team loads, with their history in the vault; failures are warnings on the team and a banner. Hidden-chain ratchets were done in S1. Unlike Go, a failed box audit does not make us rotate the team.

## Out of scope (user decision, 2026-12-15)
KBFS beyond chat attachments, Wallet (Stellar), Git, running our own bots. Account lifecycle (signup, reset, delete, email and phone, invites). Block, unblock and report; retention policies; pin and unpin; link previews; custom emoji; GIF search. Inbox extras (smart-team grouping, reordering, pinned conversations, inbox search by person). Audio and video playback or recording.
