# Roadmap after v1: parity with the official client

Order: user-visible features first, then the under-the-hood security work. Each batch is one or more commits, and Codex reviews each before the next batch starts. Every batch is live-tested against the test accounts and the official CLI.

## Features (user-visible)
- **F1: everyday chat**
  - Fix the scroll-to-top after sending.
  - Markdown rendering like the official client: `*bold*`, `_italic_`, `~strike~`, `` `code` ``, fenced code blocks, `> quote`, links, @mentions, #channels, `:emoji:` shortcodes.
  - Edit your own messages (message menu, and Up-arrow edits the last one), delete your own messages, add and remove reactions (emoji picker), and reply-to (quoted parent).
  - Older history paging on scroll-up.
  - Typing indicators (send and show).
  - Unread counts and the badge in the tab bar.
  - Desktop notifications for new messages (cross-platform crate; must also work through the Qubes notification proxy).
- **F2: proper device provisioning.** At login, name a new device. It is provisioned with the paper key: sibkey with reverse sig, subkey, and a PUK box for the new device. Afterwards we sign as that device; the paper-key-only mode stays as a fallback. This is a prerequisite for exploding messages.
- **F3: new conversations.** User search; start a 1:1 or group conversation (implicit-team creation plus `newConversationRemote2`), including with users we have never talked to.
- **F4: attachments.** Upload through a file picker, drag and drop, or paste; download and save. Inline image and video thumbnails and previews. Encryption follows the official attachment scheme (signencrypt chunks, S3 params from the server).
- **F5: teams and channels.** Browse and join or leave channels, create channels, and create teams. Manage members (add, remove, change role). Show the team description and headline. Mute, hide or unhide, and leave conversations. Show pinned messages.
- **F6: exploding messages.** Read and send them: device, user and team ephemeral keys, plus a countdown in the UI.
- **F7: people and profile panel.** Profile with bio and identity proofs, checked lazily in the background so a slow or failed proof never blocks anything. Follow and unfollow. Device list and revoking a device. Settings: change password, log out, theme, notification preferences.
- **F8: search in conversation.** Covers the messages loaded in memory, plus server-side paging back through history.

## Security (under the hood)
- **S1: Merkle tree verification.** Check the root signature against Keybase's pinned key, verify paths for users and teams (including the hidden-chain tail), and apply freshness rules. This replaces pin-on-first-use as the primary anchor; the pins remain as defence in depth.
- **S2: Identify.** Remote proof checking (as in pvl) with caching and tracking statements, matching the official guarantees. It runs off the critical path.
- **S3: Legacy and edge cases.** V1 messages, KBFS-keyed (pre-team) conversations, public chats, subteams, conflicted implicit teams, reset users (older incarnations).
- **S4: Audits.** Team box audits and hidden-chain ratchets, as Go does.

## Out of scope unless requested
KBFS (Files), Wallet (Stellar), Git, bots.
