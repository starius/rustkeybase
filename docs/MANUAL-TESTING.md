# Manual testing before using a real account

Work through the stages in order. Each stage risks more than the one before it, so go on to
the next only when the current one looks right. Stages 1–3 can never touch your real account.

## What rustkeybase writes to your Keybase account

Reading is harmless. The actions below write signed data to Keybase's servers:

| Action | Written to | Undo |
|---|---|---|
| Creating an account | a new account: its sigchain (eldest device, per-user key) | none here (delete it in the official app) |
| Creating a paper key | your sigchain: a new paper key device | revoke the paper key |
| Logging in (provisioning) | your sigchain: a new device | revoke the device |
| Follow / unfollow | your sigchain | the opposite action |
| Revoking a device | your sigchain, plus a new per-user key | none (that is the purpose) |
| Exploding messages | a new device/user/team ephemeral key, published about once a day | expire by themselves |
| Team admin actions (add, remove, role change, create team or channel) | team chain | the opposite action |
| **Automatic** team key rotation | team chain, for teams where you are an admin | none needed (harmless, but visible) |
| Messages to a restricted bot | publishes that bot's key for the team (admins only) | none needed |

The automatic rotation happens without a click: when the server asks for a rotation (someone
revoked a device or left), or when a team's box audit fails twice. The official client does the
same thing, but if you are an admin of important teams, know that rustkeybase will sign
rotations in them.

Nothing rustkeybase does deletes your account or messages, or removes other people's devices,
unless you click it.

## Stage 0: build and inspect

```sh
git log --oneline -5           # you know what you are building
nix build .                    # result/bin/rustkeybase, result/bin/kbcli
```

In QubesOS, run every stage in a **separate AppVM** (or a disposable VM for stages 1–3), not
in the VM where you keep the official client or other secrets. If you want, restrict the
VM's firewall. rustkeybase talks to:

- `api-1.core.keybaseapi.com` and `chat-1.core.keybaseapi.com` (pinned Keybase CAs);
- `*.amazonaws.com` (attachments; only Keybase's signed URLs);
- proof sites of the people whose profiles you open (twitter, github, reddit, their own web
  sites, DNS). Blocking these only makes proofs show "couldn't check".

`ss -tnp` while the app runs shows its connections.

## Stage 1: fake data, no network

```sh
RUSTKEYBASE_MOCK=1 ./result/bin/rustkeybase
```

You get the full UI against an in-memory fake account. Check the look and feel: inbox,
threads, composer and markdown (`*bold*`, `_italic_`, `` `code` ``, code blocks, quotes),
emoji, reactions, editing, replies, the exploding timer, search (Ctrl+F) and the search
across all conversations (type in the inbox's *Search* box, then Enter), the team panel,
Devices, Settings, light/dark theme, and Lock. `RUSTKEYBASE_MOCK_CACHE_FULL=1` starts with a
full message cache: the bar at the bottom, Settings → *This computer* → *Cache size*.

For a long scrolling/search playground, run a separate synthetic account:

```sh
./scripts/demo-chat ./result/bin/rustkeybase 10000
```

Unlock with `password123`, then open **alice,bob,carol** (the snippet says
“Scrolling/search playground”). This chat exists only in the synthetic **you** account,
not in any real Keybase account. The launcher uses temporary data/settings directories,
removes those directories when the app exits, and starts the mock without simulated
request delays or frequent incoming messages. Its history is recreated on every launch. The mock also simulates a five-second connection
interruption every minute; history stays available locally during it.

The newest page and every older page mix short and long paragraphs, Keybase formatting,
quotes, code blocks, clickable mentions, Unicode/emoji, image previews, PDF/video/audio
attachments, revoked-device warnings, edited/deleted/unavailable rows, reactions, replies,
and live/expired/early-exploded messages. Video/audio appear as downloadable attachments;
the app does not play them. Downloads contain mock data, not real media/documents.
Try `needle` for sparse hits (one per 400 messages), or `codesample`, `revokedsample`, and
`scrolltest` for specific kinds; test both chat search and the global Messages search,
including sender filters and regular expressions. Exploding messages are excluded from
search just as they are for real accounts. Pass a larger message count (up to 100000) to
increase the history.

With the chat history active, or an empty composer focused, **Page Up/Page Down** move
by a screen with a small overlap. **Home** shows the oldest loaded history and fetches
one older page if available; press it again to continue back. **End** returns to the
newest messages, including from a detached search result. Drafts, search boxes and modal
fields retain their normal editing/navigation keys.

The equivalent environment switches are `RUSTKEYBASE_MOCK=locked`,
`RUSTKEYBASE_MOCK_BIG=10000`, `RUSTKEYBASE_MOCK_LATENCY_MS=0`, and
`RUSTKEYBASE_MOCK_INCOMING_S=86400`.

## Stage 2: the password vault, still no account

Start without the mock and with a scratch data directory:

```sh
export XDG_DATA_HOME=$(mktemp -d)
./result/bin/rustkeybase
```

1. Choose a password. Quit and start again: it asks for the password, and a wrong one fails.
2. Start a second copy while the first one is open. It must refuse ("vault is in use").
3. `ls -l $XDG_DATA_HOME/rustkeybase/` shows `vault.bin` (mode 600), `vault.bin.lock`
   (empty), and nothing else.

## Stage 3: throwaway accounts

Create two new Keybase accounts, A and B, with the **official** client (in a different VM).
For A, also make a paper key (`keybase paperkey`). Optionally create a third account C to
test bots.

Log in to rustkeybase as A with A's paper key and a name for this computer. In the official
client, `keybase device list` for A now shows that device. Then go through this list, using
B in the official client as the other side:

- **Messages:** send and receive in a 1:1 chat both ways. Also check edit, delete, reactions,
  replies, typing, unread markers and desktop notifications (with each notification setting).
  Then Settings → Notifications → *Show notifications* → *the app's own popups*: while A's
  window shows another conversation, B's messages show a popup in the top-right corner of the
  screen, with what the privacy setting allows; it goes after about 5 s but stays while the
  pointer is on it; several stack (at most three); a click opens B's conversation and brings
  the window to the front; Lock closes them all and none appear while locked. On a desktop
  without a notification service (no notification daemon), *Automatic* shows the popups too.
- **New chats:** start a new 1:1 and a group chat from "New chat".
- **Attachments:** send a file and an image, and download B's (the preview shows; the saved
  file is identical to the sent one: compare `sha256sum`).
- **Exploding messages:** send one with a 30 s timer; it explodes on both sides. B's exploding
  messages explode on your side too. "Explode now" works.
- **Exploding retention:** B sets `keybase chat retention-policy <team> --channel '#x' --explode
  1h` (then the team's with `--explode`, the channel with `--inherit`). Without a restart A's
  composer shows `1h`, the picker offers "60 minutes (Chat policy)" and shorter lifetimes, and
  the top of the thread says "Messages in this channel will explode after 60 minutes." A's
  messages arrive at B exploding after 1 h (or after a shorter chosen timer); attachments are
  refused. Restore the policies afterwards (`--keep`, `--inherit`).
- **Teams:** B creates a team and adds A. A reads and writes in #general, and joins and leaves
  another channel. In a team owned by A, add B, change B's role, and remove B; B then can't
  read new messages.
- **Profiles:** open B's profile, follow and unfollow. B's `keybase list-followers` reflects
  each change. Open a well-known user's profile (for example `chris`): proofs must match
  `keybase id chris`.
- **Search:** Ctrl+F in a long conversation, with `from:`, `before:` and `after:`.
- **Search across all conversations:** type a word you sent to B and in a team channel into the
  inbox's *Search* box. Conversation names still filter as you type; Enter (or *Search
  messages for “…”*) lists the messages below them, grouped per conversation, newest first,
  with the progress ("Searching cached messages…", then "Searching history online… n of N
  conversations, back to …"). *Stop* stops at once and *Continue* goes on; clicking a hit
  opens its conversation at the message; *More in this conversation…* (after 50 hits) opens
  that conversation's own search; Esc or clearing the box returns to the inbox. Edit or delete
  a hit (here or from B's client): it changes or goes. With the app's debug log
  (`RUSTKEYBASE_LOG=debug`), a second search of the same word logs "cached phase done" with
  every conversation searched and no online phase. `kbcli search-all <query>` does the same
  from the command line and prints the time of each phase.
- **Devices:** provision a second throwaway device for A (for example with the official client in
  another VM), revoke it from rustkeybase, and check that messaging still works both ways
  afterwards. The current device shows "This device" and has no Revoke button (`kbcli revoke`
  refuses it too, saying to log out and revoke it from another device).
- **Add a device:** in Devices → Add a device → Add a computer, type the phrase shown into a
  second machine (official `keybase login` choosing this device, or rustkeybase's "Use another
  device"), or type its phrase here. Check that the confirmation shows the new device's name and
  type, that Cancel there makes the new device fail and adds nothing, and that after "Yes, add it"
  the new device can read and send and appears in Devices. On a device signed in with a paper
  key, the dialog asks for the Keybase password once: a wrong one is refused; after a password
  change it asks again. On an account with a random password, it explains to use another device.
  Revoke the test devices afterwards.
- **Paper keys:** Devices → Add a device → *Create a paper key*. The phrase is shown once; *Done*
  needs *Yes, I wrote this down.* The official `keybase device list` for A shows the new paper
  key under its first two words. Log in a second machine with it, then revoke both.
- **Bots (optional):** make C a restricted bot in A's team and advertise a command (see the
  official `keybase chat api` docs). Check the bot label, `!` suggestions, and that C's client
  can read commands sent to it but not other messages.
- **Lock and restart:** Lock, unlock, quit, start again. Everything comes back; the vault password
  is required.

Check that nothing in plaintext leaked to disk. Send yourself a message with a unique word,
such as `zebracanary42`, then:

```sh
grep -rl zebracanary42 ~ /tmp /var/tmp 2>/dev/null
```

The search must find nothing (the vault and the message cache are encrypted). Also check
`~/.cache` and `~/.local/share` for anything that rustkeybase created besides the vault and
its message cache (`vault.bin.cache/`: a `manifest` and chunk files with random names, all
mode 600 in a 700 directory).

Then check the message cache (Settings → *This computer*, or `kbcli cache-status`):

- Open a long conversation, quit, start again and open it: the newest messages appear at once
  from the cache, then the view is brought up to date.
- With the app closed, have B edit and delete messages of theirs (and send an exploding one).
  Open the conversation again: the edit and the delete are shown, and
  `KB_VAULT=… KB_VAULT_PASSWORD=… KB_NEEDLE=<word of the deleted or exploding message>
  cargo test -p kbcore --lib live_cache_plaintext -- --ignored` (it decrypts every chunk) does
  not find the word.
- Turn *Keep an encrypted copy of messages on this computer* off: `vault.bin.cache/` is gone.
- The size and the full bar, on a copy of the vault: with the app closed,
  `RUSTKEYBASE_TEST_CACHE_MIN_KIB=16 KB_VAULT=… kbcli cache-size 24K`, then start the app with
  `RUSTKEYBASE_TEST_CACHE_MIN_KIB=16` and open several conversations. Within a minute (or at
  once in Settings → *This computer*) the cache is full: "24.0 KiB of 24.0 KiB…", a *Full* line,
  and the bar at the bottom ("Message cache is full (24.0 KiB)…") under the composer, covering
  nothing. × hides it until the next start. *Increase size* opens the size presets; pick
  256 MiB: the *Full* line and the bar go. Picking any smaller size asks
  first ("Lower the cache to …? It held … when last checked: older history may be removed").

Finally, log out in Settings: the vault is deleted, but the device is **not** revoked (same
as the official client). Revoke it from the official client.

### Creating an account

Only with a throwaway username (it is public and can't be reused). On a fresh vault (or after
logging out), click *Create an account*:

- Type a taken name (`chris`): "Sorry, this username is already taken. Did you mean to log in as
  chris?" and *log in as* fills the login form. A reserved or invalid name (`a`, `keybase`) is
  explained; *Continue* stays off until the policy box is ticked.
- Name the computer and *Create account*. Then the paper key page: check the skip warning, then
  create one, tick *Yes, I wrote this down.* and *Done*. The app opens.
- From B (official): `keybase id <new>` is valid (no proofs yet), `keybase sigs list <new>` shows
  eldest, subkey, per_user_key, then the paper key's sibkey and subkey. Chat both ways,
  including exploding messages.
- Log in on a second machine with the paper key, then revoke that device from rustkeybase.
- Interrupt a sign-up (kill the app while *Creating your account…*): at the next unlock it is
  finished ("Finishing login…") or, if Keybase never got it, you are back at the login screen.

## Stage 4: your real account

Do this in a VM of its own. Use the official client (elsewhere) as your safety net: it still
works, and it can revoke rustkeybase's device at any time.

1. Make a **new** paper key just for this login (`keybase paperkey` in the official client).
   After the login you can revoke that paper key again: the paper key isn't needed by the new
   device, and its phrase is not stored.
2. Log in with a recognisable device name, for example `rustkeybase-qubes`. (The app no longer
   offers acting as the paper key itself, which stored the phrase in the vault.)
3. Choose a strong vault password. It is the only protection for your device keys on disk.
4. First, just read: the inbox, a few conversations, teams. Compare with the official client:
   the same messages, and no unexpected warnings. A red warning (verification failed, or
   messages from a revoked or reset key) is worth comparing with the official client before
   you trust either.
5. Send a message to someone you know, or to yourself in a team, and check in the official
   client that it arrived and shows no warning.
6. Use it for a while with the official client still installed elsewhere. In the official client,
   look at `keybase device list` and the team admin logs now and then: rustkeybase should add
   only its own device, and the team key rotations listed in the table above.

If something looks wrong, revoke the `rustkeybase-…` device from the official client. That
ends its access completely; delete the VM (or `vault.bin`) as well.

## Reporting problems

`kbcli` uses the same core as the GUI, which helps to narrow problems down. It can run on a
**copy** of the vault while the GUI is closed:

```sh
KB_VAULT=/path/to/copy-of-vault.bin kbcli convs
KB_VAULT=/path/to/copy-of-vault.bin kbcli read <conversation> 20
```

Don't paste paper keys, vault passwords or vault files into bug reports.
