# rustkeybase

rustkeybase is an independent, unofficial client for the Keybase service, written in Rust: **one binary, no Go daemon, no GUI↔service split.** It is not affiliated with or endorsed by Keybase.
It speaks the Keybase protocol itself. It verifies sigchains, team chains, and message signatures and encryption, and its desktop UI is modelled on the official client.

- **CPU rendering only:** iced uses the `tiny-skia` software renderer, so there is no GPU and no wgpu. It works in QubesOS AppVMs and over remote displays.
- **One app password:** on first start you choose a password that unlocks all accounts on this computer. Argon2id and XChaCha20-Poly1305 protect an encrypted key vault containing independent random keys for each account's encrypted vault. Device keys, identity pins, chain tails and privacy settings remain separate per account. Settings → *App security* changes the shared password; the password change atomically re-encrypts the key vault without rewriting every account. While unlocked, vaults are locked against other processes (`<vault>.lock`): a second app or `kbcli` on the same vault refuses to start instead of overwriting it with stale state.
- **No plaintext chat on disk:** by default, conversations you open are kept in an encrypted local message cache (`<vault>.cache/`, see `docs/protocol/cache.md`) so they reopen at once and their history can be searched without downloading and verifying it again. Each chunk is compressed, padded and sealed with XChaCha20-Poly1305 under a random key that lives only inside the vault; the vault also holds the cache's generation, so old cache files restored on their own are refused. Exploding messages are never stored, nor anything of conversations whose retention makes messages explode. Deletes, edits, retention and leaving a conversation are applied to the cache; logging out, a revoked device or an account reset delete it; locking drops its key from memory. Someone who reads the disk learns no message content, but does learn roughly how much is cached per conversation (file count and sizes, rounded up to 4 KiB) and when it changed. The cache is capped at 1 GiB by default (Settings offers 256 MiB to 32 GiB; `kbcli cache-size` sets 128 MiB to 64 GiB). When the cap makes it drop history it would keep, it is full: a slim bar at the bottom of the window says so (hidden with ×, until the next start or the next time it fills up) and *Increase size* opens the setting. Settings → *This computer* shows where the vault and the cache are, sets the cache size (asking before any smaller size), and turns the cache off (deleting it at once) or clears it; with it off, messages are kept only in memory.
- **Private notifications:** desktop notifications leave the encrypted vault, so Settings offers full preview, sender only (the default) or none. Nothing is notified while locked. Notifications automatically use the desktop's notification service (`org.freedesktop.Notifications` on the session bus) when available, and the app's own popups otherwise. Group-chat settings independently control desktop and mobile notifications (all activity, mentions only or never), with an option to ignore channel-wide mentions; these synchronize with your other Keybase devices. The popups are small undecorated always-on-top windows stacked in the top-right corner of the screen (a few at most, the newest replacing the oldest), showing what the privacy setting allows; one goes after about 5 s, not while the pointer is on it, and a click opens its conversation and brings the app to the front. They stay inside the app (their text is wiped when they close) and all close when the app locks. On X11 they are not managed by the window manager, so they take no keyboard focus; on Wayland the compositor decides where windows go, so they may not appear in the corner. Whether the desktop has a notification service is asked once at start (its name only, nothing is shown). Without one (e.g. a QubesOS AppVM or a bare window manager with no notification daemon installed) desktop notifications cannot be shown: this logs `desktop notification failed: no notification service on the session bus` once per session, with a hint to install a notification daemon, and Settings → Notifications says so. Other failures are logged by kind (`no session bus`, `timeout`, `other`).
- **Scheduled messages:** use the clock beside the chat composer to schedule a text (including its reply and timer). The **Scheduled messages** tab, between Chat and Devices, manages the current account's queue grouped by chat and ordered by send time. Each chat's **Scheduled** button opens the same controls for that chat. Drafts are encrypted in that account's vault and survive restart; delivery requires the app running with the account unlocked and connected. Messages missed while the app was closed or the account locked are held for review by default: unlocking opens a highlighted **Overdue messages** section first, with **Send now**, Edit, Reschedule and Cancel. Settings → Notifications → Scheduled messages can enable automatic delivery of missed times, also releasing existing overdue holds. A confirmed send leaves durable unread attention and a “Scheduled message sent” notification, treated like an incoming mention under that account's privacy and chat notification settings. Timeouts never trigger blind retries: uncertain deliveries retain the original outgoing ID and payload for explicit checking/retry. **Remove local copy…** can discard an uncertain queued copy after confirmation; it cannot remove an already delivered message. Scheduled attachments are not supported.
- **Profile pictures:** as in the official client, the pictures of the people and teams on screen (inbox, the open conversation, its members or participants and bots, the people found and picked in *New chat*, a profile) are looked up in batches of up to 50 names with `image/username_pic_lookups` and `image/team_avatar_lookups` (format `square_192`) on the Keybase API, then downloaded only from Keybase's image store, `https://s3.amazonaws.com/keybase_processed_uploads/<file>` (any other URL is ignored): Mozilla's roots, no redirects, no proxy, public addresses only, at most 1 MiB, no cookies or credentials. Keybase and Amazon thus see whose pictures this computer asks for. Pictures go through the restricted image decoder (PNG, JPEG or WebP only, at most 1024x1024 and 16 MiB of pixels), are scaled to 96x96 and kept in memory only (at most 24 MiB, the least recently shown go first); letters show until one arrives and when there is none or it fails (logged by error kind only). Settings → *This computer* → *Show profile pictures* (on by default, kept in the vault) turns them off: then no picture is looked up or downloaded at all.
- **Nothing slow blocks the UI:** every network operation is async with a timeout. A conversation that fails to load is marked on its own and doesn't block the others. Identity proofs (twitter, github, …) are checked only in the background, with at most four HTTP/DNS proof checks across the app at once and a timeout for each admitted check: opening a conversation or a profile never waits for them.

## Build & run

```sh
nix build .            # → ./result/bin/rustkeybase
nix run .
nix develop            # cargo, clippy, rust-analyzer; sets LD_LIBRARY_PATH for winit
cargo run -p kbgui     # inside nix develop
nix build .#portable           # → ./result/bin/{rustkeybase,kbcli} for any glibc ≥ 2.28 distro
nix build .#portable-tarball   # → ./result/rustkeybase-0.1.0-x86_64-linux.tar.gz
```

`nix build .` gives a plain ELF executable, not a wrapper script. The libraries the GUI opens at run time (X11, xcb, xkbcommon, Wayland) are found through its `RUNPATH`, which points into the nix store.

**Portable build** (`.#portable`, for distributions without nix): built with `cargo zigbuild --target x86_64-unknown-linux-gnu.2.28`, so it needs no glibc symbol newer than 2.28 (Debian 10+, Ubuntu 18.10+, RHEL 8+, Fedora 29+). All Rust code, `ring`'s C and assembly, and the unwinder (zig's libunwind, so no `libgcc_s`) are linked in; the binary links only to glibc (`libc`, `libm`, `libdl`, `libpthread`), uses the standard `/lib64/ld-linux-x86-64.so.2` and has no `RUNPATH`. It is built without pkg-config, so `x11-dl` and `tiny-xlib` don't bake nix store directories into their `dlopen` paths: the libraries are opened by soname from the system. The tarball adds the licenses and `README-portable.txt` with the runtime packages to install.

The GUI can't be fully static: winit, softbuffer and xkbcommon `dlopen` the display libraries (`libX11`, `libX11-xcb`, `libxcb`, `libXcursor`, `libXi`, `libxkbcommon(-x11)`, `libwayland-client`), and `dlopen` is unavailable in a static musl binary and can't load the host's glibc-linked libraries from one. So the portable build targets an old glibc instead. Notifications, the portal check and *Show in folder* speak D-Bus in Rust (zbus); only rfd's portal file dialog `dlopen`s `libdbus-1.so.3`, and without it the app uses its built-in file browser.

*Trade-off.* `ldd` lists only glibc, but that isn't the whole story: the display libraries above are opened at run time and must be installed on the host. Every X11 or Wayland desktop already has them; minimal installs may lack `libxkbcommon-x11` (see `README-portable.txt` for the package names). Before opening its window the app probes those of the backend winit will use (`dlopen`, through its `RUNPATH` in the nix build; Wayland when `WAYLAND_DISPLAY` or `WAYLAND_SOCKET` is set, else X11): if any cannot be loaded it lists them with the packages to install and exits with code 1 instead of panicking inside winit. We chose this deliberately over the alternatives:

- *Bundling* the display libraries next to the binary would remove that requirement, but the result is a directory, not one file, and it ships copies of system libraries that then need their own security updates.
- A *truly static* binary would need winit to talk to X11 and Wayland in pure Rust and a pure-Rust replacement for `libxkbcommon` (keyboard layouts, dead keys, compose). Those crates are young and little used, which conflicts with the supply-chain policy below, and keyboard handling on non-US layouts would likely regress.

**Runtime dependencies of the portable binary.** Besides glibc ≥ 2.28, it opens these libraries when it starts:

| Library (soname) | Needed for | Debian/Ubuntu package | Fedora/RHEL package |
|---|---|---|---|
| `libX11.so.6`, `libX11-xcb.so.1`, `libxcb.so.1` | X11 window | `libx11-6`, `libx11-xcb1`, `libxcb1` | `libX11`, `libX11-xcb`, `libxcb` |
| `libXcursor.so.1`, `libXi.so.6` | X11 cursor and input | `libxcursor1`, `libxi6` | `libXcursor`, `libXi` |
| `libxkbcommon.so.0`, `libxkbcommon-x11.so.0` (needs `libxcb-xkb.so.1`) | keyboard layouts | `libxkbcommon0`, `libxkbcommon-x11-0` (pulls in `libxcb-xkb1`) | `libxkbcommon`, `libxkbcommon-x11` |
| `libwayland-client.so.0` | Wayland window (only under Wayland) | `libwayland-client0` | `libwayland-client` |
| `libdbus-1.so.3` | the desktop's file dialog (optional: without it the built-in file browser is used) | `libdbus-1-3` | `dbus-libs` |

Text fonts, the color emoji font and the TLS roots are built in.

On a minimal Debian or Ubuntu system, such as a minimal Qubes template, install them with:

```sh
sudo apt install --no-install-recommends \
  libx11-6 libx11-xcb1 libxcb1 libxcursor1 libxi6 libxkbcommon0 libxkbcommon-x11-0
# optional: Wayland, the desktop file dialog
sudo apt install --no-install-recommends libwayland-client0 libdbus-1-3
```

On Fedora: `sudo dnf install libX11 libX11-xcb libxcb libXcursor libXi libxkbcommon libxkbcommon-x11`. In Qubes, install them in the template, not in a disposable or app qube, where they are lost on restart. To see what the binary looks for, run `LD_DEBUG=libs ./rustkeybase 2>&1 | grep 'find library'`. On a system with nix, `nix build .` gives a binary that finds all of these in the nix store instead.

The result runs on x86_64 glibc distributions from 2018 on. It does not run on musl distributions (Alpine), on other architectures, or on NixOS without `nix-ld` (use `nix build .` there). Building it prints `linker stderr: ignoring deprecated linker optimization setting "1"`: rustc passes `-Wl,-O1`, which zig's linker ignores. It is harmless.

Dev and test CLI (no GUI): `cargo run -p kbcore --bin kbcli -- <login|provision|provision-device|add-device|user|id|follow|unfollow|devices|revoke|team|inbox|read|send|reply|edit|delete|react|older|typing|mark-read|mark-unread|watch|users|newconv|upload|download>`. Credentials come from `KB_USER` / `KB_PAPERKEY`, or from a no-echo prompt. Team and channel commands (`team-info`, `team-create`, `team-add`, `team-rm`, `team-role`, `team-leave`, `team-desc`, `channels`, `channel-create`, `channel-join`, `channel-leave`, `headline`, `mute`, `hide`, `convs`, and `say <conv> <text>` (sends as the app does, keying bot commands for restricted bots), `search <conv> <query>`, `search-all <query>`, `bot-commands <conv>`, `add-device`, `revoke`) run through the app's client and need `KB_VAULT`.

`RUSTKEYBASE_MOCK=1` runs the GUI against in-memory fake data (`RUSTKEYBASE_MOCK_CACHE_FULL=1`: with a full message cache; `RUSTKEYBASE_MOCK_INCOMING_S=n`: mock messages every n seconds). `RUSTKEYBASE_THEME=dark` (or `=light`) overrides the saved theme for one run.

### Outside the vault

GUI storage lives under `$XDG_DATA_HOME/rustkeybase/gui-v2/` (default `~/.local/share/rustkeybase/gui-v2/`). Its `app.vault` is the encrypted key vault protected by the shared app password. Each account's separate encrypted vault and cache live in `accounts/<random-id>/`: `vault.bin` and `vault.bin.cache/`. Older GUI storage and passwords are left untouched and are not imported; add those accounts again in this version.

The local `accounts.index` registry in the same `gui-v2/` directory contains random slot identifiers, the selected slot, usernames learned after login and dismissed-revocation flags. Usernames are **plaintext**. It contains no credentials, passwords, message text or privacy settings. Registry files have mode 0600, directories 0700, and a process lock prevents two GUI processes from replacing each other's account list.

The shared theme is in `$XDG_CONFIG_HOME/rustkeybase/settings.toml` (default `~/.config/rustkeybase/settings.toml`). Each account's `settings.toml`, beside its vault, stores its non-secret search and file-browser preferences. Notification privacy, avatar fetching and cache choices stay in that account's vault. The shared app password is never stored in these preference files. Preference files are written atomically with mode 0600; independent background writers keep each account's latest choice. An orderly close gives all writers a shared two-second flush deadline. Mock mode uses an in-memory account registry and the same shared theme file.

Click your name at the top left to switch accounts or choose **Add account**. The selected row is checked and marked **Current**. Unfinished setups have no placeholder row. **Add account** resumes them even when every account slot is in use.

If a saved account shows **Unlock failed**, select it to see the error and retry. **Duplicate · Sign out** opens the duplicate account's recovery screen. You can return to the existing account or complete the normal sign-out checks for the duplicate. A completed sign-out removes only that account's row and credentials.

A revoked account gets an attention dot until its explanation has been displayed. Leaving it then removes the row and preserves its encrypted files and wrapped key.

One app unlock opens all active accounts; adding an account uses the same app password. Notifications arrive together and popup stacks are shared. Unread chat names are bold, while orange dots follow desktop conversation preferences: all activity, mentions/replies (honoring ignored channel-wide mentions), or never. Account attention is derived from important chats; counts of other unread messages stay neutral. **Lock app** locks every account and stops their notifications and scheduled deliveries until the next unlock. The light/dark theme and app password are common to all accounts.

### Files

Attaching and *Save as…* use the desktop's file dialog through the xdg-desktop-portal when one is running (or can be started) on the session bus. Without a portal (QubesOS AppVMs, bare window managers) the app has its own file browser: folders first, hidden files on request, symlinks marked, a path box (`~` works), and a question before replacing a file. `RUSTKEYBASE_FILE_DIALOG=builtin` or `=portal` forces one. Downloaded files are never opened by the app (they are untrusted). *Show in folder* asks the file manager over D-Bus (`org.freedesktop.FileManager1`), else starts the default folder application (`xdg-mime query default inode/directory`), else `xdg-open`. Programs the app starts get `LD_LIBRARY_PATH` without the entries listed in `RUSTKEYBASE_WRAPPER_LD_LIBRARY_PATH` (`nix develop` sets both for `cargo run`); host programs fail to load with nix's libraries.

### Logging

The app and `kbcli` log failures to stderr, one line each: `2026-12-15T10:11:12.345Z WARN  kbcore::conn: chat server connection failed: io: ConnectionRefused`. `RUSTKEYBASE_LOG` sets the level: `off`, `error`, `warn` (the default), `info` or `debug`. Logged are failed network operations and backend calls, background work (chat pushes, key generation and rotation, team audits), messages that fail verification, file dialog, file manager and link problems, downloads and uploads, provisioning and team changes.

Logs never contain message text, attachment names or contents, file paths, passwords, paper keys, keys or tokens. Errors are logged by fixed kinds and codes only (`team`, `io: NotFound`, `api user/lookup: code 205 (http 200)`, `http s3 PUT: timeout`), never with the text of an error from a server, the OS or D-Bus, which could echo URLs (signed attachment URLs carry credentials), paths or what was sent. `info` adds connection, reconnect and file dialog events.

## Logging in

You log in with your **username + a paper key + a name for this computer**. The paper key signs in this computer as a new desktop device of your account, as the official client's paper-key provisioning does: a fresh signing key (sibkey, with its reverse signature) and encryption key (subkey) are added to your sigchain, and your current per-user key is boxed for the new device. As Go's `fetchLKS` does, the paper key also reads your account's local-key-security (LKS) secret from Keybase (`passphrase/recover`, sealed to the paper key's encryption key); the vault keeps it so this computer can add devices later, and once the device is on the sigchain it posts its own `device/update` (a fresh LKS server half and the LKS client half sealed to its own encryption key), as Go's `DeviceKeygen.pushLKS` does. The device keys live only in the vault; the paper phrase is not kept. A device signed in with a paper key is a normal device.

A paper key is a full key to your account: anyone who has it can add devices and read everything. That is why the app never keeps it. If you lose a computer, revoke just that device from another device, or from a fresh computer you sign in to with your paper key; the paper key was never on the lost computer, so it stays valid. (A vault in the command line's paper-key-only mode, or one whose login was interrupted, does hold the paper key: if such a computer is lost, make a new paper key and revoke the old one and the device. Settings says so on that computer.) Keep it offline. You can create a paper key with `keybase paperkey` in the official client, or in Devices → Add a device → *Create a paper key* here.

Device names follow the official rules (3–64 characters, letters, digits, space, `+ _ - '`) and must not repeat a name you have used before. The device shows up in `keybase device list` like any other; if you lose this computer, revoke it from another device (the official app, or the Devices tab here). Logging out deletes the vault but, as in the official client, does not revoke the device.

**Paper-key-only mode** (the app acts as the paper key itself and keeps the phrase in the vault; nothing is written to your sigchain) is no longer offered by the app, since it keeps a full key to the account on disk. `kbcli` commands run without `KB_VAULT` still act as the paper key (`KB_USER`, `KB_PAPERKEY`; nothing stored), for tests and scripting. A vault already in that mode still opens in the app, which says so in Devices and Settings: log out and log in again to sign this computer in as a device. A revoked device (or paper key) stops working at the next start; there is no silent fallback to the paper key.

`kbcli provision <name>` does the same from the command line (`KB_VAULT` names the vault to keep the device keys in; with `KB_VAULT` set, every `kbcli` command acts as that device).

**Logging in with another device.** Instead of a paper key you can choose *Use another device instead of a paper key*, enter your username and a name for this computer, and say whether the other device is a computer or a phone. The app shows a secret phrase and its QR code. Type the phrase on the other device (Devices → Add a device → New computer; on the command line `keybase device add`), or type the phrase the other device shows into this computer. The two devices then run the official device-to-device protocol (kex2, `docs/protocol/kex2.md`). The other device signs this computer's new keys into your sigchain and boxes your per-user key for it. The result is the same as paper-key provisioning: same device-name rules, keys only in the vault. The phrase is never stored or logged. Before posting anything, the app checks that the other device is a current, non-revoked desktop or mobile device of the account you are logging into, verified against the Merkle tree. It also checks that the link it signs extends your sigchain's current tail and that the per-user key it receives matches the sigchain. Otherwise it refuses. After the post it checks that the new keys appear in your Merkle-anchored sigchain. `kbcli provision-device <name> [computer|phone]` does the same from the command line (`KB_USER`, `KB_VAULT`). It prints the phrase and QR code and reads the other device's phrase from stdin.

If the login is interrupted, a device that was never sent is discarded. A device that may have been sent is kept: on the next start the app shows "Finishing login…". It opens once the new keys appear on your sigchain, and asks you to log in again only once another change to your sigchain proves they can never be added. Until then you can retry.

**Adding a device from rustkeybase.** Devices → *Add a device* → *Add a computer* or *Add a phone or tablet* lets this app approve a new device, as the official app's Devices → Add a device does (paper keys are still made in the official app). The app shows its secret phrase (and, for a phone, the QR code); type it on the new device when it asks to be authorized by another device, or type the phrase the new device shows. When the new device connects, the app asks *Add device "name"?* with its name and type; nothing is signed before you confirm. It then signs the new device's key with this device's key, after checking the new device's reverse signature over exactly the link this app prepared, and boxes your per-user key for it. Afterwards it checks that your Merkle-anchored sigchain shows the new device. It refuses while a revocation of yours is not confirmed, and it holds off revocations until the new device is on your sigchain.

The new device also needs your account's local-key-security (LKS) secret, a value derived from your Keybase password, to protect its keys. Every way this app signs a computer in gives it that secret: a paper-key login reads it with the paper key, another device sends it, and sign-up makes it. The app checks this **before** offering the choice of computer or phone. If the vault's copy is outdated (your Keybase password changed since) and the account has a password, the app asks for your **Keybase password once**: it checks the password with Keybase, as the official client's login does, and keeps only the derived secret in the vault, never the password. Accounts with a random password have no password to enter; a device that lacks the secret there was signed in by an older rustkeybase, or its login could not fetch it (the paper key's copy could not be read, or the other device's did not open; the login then goes on, and the vault records why). The dialog and the device's row in Devices say which, and that it cannot add devices or make paper keys: add the device from another device, or log out and sign in again. `kbcli lks-recover` repairs such a device: Keybase's copy for the device's own key first, else a paper key (`KB_PAPERKEY`, used once). `kbcli add-device [computer|phone]` adds a device from the command line (`KB_VAULT`; `KB_PASSWORD` if needed; `KB_CONFIRM=yes` skips the question). Details: `docs/protocol/kex2.md` §6.

**No password.** Accounts made by this app (and by phones and the official desktop app) have a random password nobody knows (`user/has_random_pw`). Then new devices sign in only with a paper key or from another device, and a lost account cannot be recovered with a password. The Devices page says so at the top; with no paper key on the sigchain either, it warns that losing your devices loses the account and offers *Create a paper key*.

**Logging out.** Logging out deletes the vault; the device stays on your account, unusable here, until you revoke it from another device. Go refuses to log out of a random-password account at all (`libkb/logout.go` `CanLogout`: set a password first). A password does not help here either: on an account that has keys it cannot sign in a new device, so with nothing else only an account reset would get you back, losing your history. So the app checks the Merkle-anchored sigchain, whatever the password: if another active computer or phone or an active paper key exists, it confirms with what that means; if neither exists, logging out is blocked, with *Create a paper key*. A paper key whose phrase is in this vault (paper-key-only mode, an interrupted login) does not count, since logging out deletes that copy: when it is the only way back, the app names it by its first two words and signs out only after you tick that you have it written down. The check runs again right before the vault is deleted, in the same step and with no revocation of ours in between; if it fails (for example offline) or no longer allows it, nothing is deleted and the app says why.

**Retiring this computer.** The Devices tab cannot revoke the device you are using (that would lock you out); it shows *This device* instead of *Revoke…*. To retire this computer, log out (Settings), then revoke it from another device: the official app, or the Devices tab of another rustkeybase.

**Creating an account.** On the login screen, *Create an account* follows the official app's sign-up (`docs/protocol/signup.md`): pick a username (2–16 characters: letters, digits and `_`; checked as you type with Keybase's `user/username_available`, so you see at once whether it is taken, reserved or invalid) and accept the Keybase Acceptable Use Policy; then name this computer (same rules as above). As in the official app, the account gets a random password nobody knows and no email address. This computer becomes its first device: its keys, the per-user key and the eldest link of your sigchain are made and kept in the vault **before** anything is sent, and the new account is checked afterwards on your Merkle-anchored sigchain. If the sign-up is interrupted, the keys stay in the vault and the app finishes it at the next unlock (they are discarded only when Keybase shows the account was not made with them). Then the app recommends a **paper key**, as the official command line does at sign-up: 13 words shown once ("This is the only time you'll see this so be sure to write it down."), and *Done* only works after you tick *Yes, I wrote this down.* It is the only way back into the account if you lose this computer or the vault password. You may skip it after a warning (the official app makes none at sign-up either) and make one later in Devices → Add a device → *Create a paper key*. The phrase is never stored or logged and is wiped from memory when you leave the page. `kbcli signup` (`KB_VAULT`, `KB_USER`, optional `KB_EMAIL`, `KB_DEVICE_NAME`) and `kbcli paperkey` do the same from the command line.

What sign-up sends to Keybase: the username, a salt and the password's hash and public key (the random password itself never leaves the computer; it is not kept either: only the key-storage secret derived from it, in the vault), the platform ("linux"), no email unless `KB_EMAIL` is set, then the eldest device key, its encryption key and the per-user key (signed links, the per-user key boxed for this device), and the server half of this computer's local key-storage secret plus its client half boxed for this device, as the official client does. A paper key adds two more signed links (its signing and encryption keys, signed by this device) and the per-user key boxed for it.

## Security model (v1)

What is verified:
- TLS: only the pinned Keybase CAs are trusted, never the system roots.
- Merkle tree (`docs/protocol/merkle.md`):
  - Every root is checked against Keybase's pinned Merkle signing key.
  - Every newer root must link back by skip pointers to the last root we verified. That root is
    stored in the vault. Before any root is stored, the built-in checkpoint takes its place.
  - Roots older than a week are refused. This only bounds a frozen server; it does not guarantee
    current revocation status (up to a week of revocations could be withheld).
  - Each newer root is saved to the vault before it is used, so a restart cannot roll it back.
    Chat sends use the same verified root as user and team loads.
  - The trust-on-first-use pins from before Merkle verification are kept as defence in depth: the eldest key per user, the genesis link per team, and monotonic chain tails.
- Users:
  - Each user is anchored in the Merkle tree: the replayed chain must end at the tree's chain tail,
    the eldest key and reset state come from the tree, and the username↔uid binding is proved.
  - Full sigchain replay, signature checks, and sibkey/subkey/revocation handling.
- Per-user keys: the boxes are opened, and the derived public keys are checked against the chain.
- Identify (profile panel, `kbcli id`; `docs/protocol/identify.md`): the identity table of the
  verified sigchain (PGP-signed legacy links included), remote proofs checked with the proof
  validation kit (PVL) named by the signed Merkle root, as Go does, plus the parameterized
  (generic social) proofs. Results are cached in the vault with Go's freshness rules. Following
  a user signs a track statement of their identity; later identifies compare against it, and a
  followed user whose proofs broke is flagged in the inbox, the conversation and the profile. Profiles show follower/following counts; click a count to browse the list and open another profile. Back returns to the same list and page.
  Proof fetches go to the proof sites (twitter, github, DNS, your own web site…) over normal web
  PKI, not the pinned Keybase CAs, like the official client. As their URLs come from other
  people's proofs, they only ever reach public addresses (checked on every redirect; no proxy).
  DNS proofs use only the system's resolvers (no fallback to Google's, unlike Go): if none
  answers, the proof shows as not checked. PGP subkeys count only with valid binding and
  back-signatures; PGP verification runs on a few bounded blocking workers, with the signed
  data bounded by its expected size.
- Devices: revoking a device posts the revoke link together with a new per-user key boxed for the
  remaining devices (with the previous key in its prev box) and a new user ephemeral key for their
  device EKs, under a downgrade lease, as Go does. The revocation is recorded in the vault before
  it is posted; until our Merkle-anchored chain settles it, no keys
  are published (per-user, user/team EKs, team keys), so none can go to the device being revoked.
  The device in use is never revoked from itself.
- Adding a device (kex2 provisioner): the new device's link is rebuilt from our own skeleton and its
  reverse signature checked as Go does; the user confirms its name and type before we sign; it
  runs under the same key-publication lock as other publishers, and the result is checked on our
  Merkle-anchored chain. Only the LKS client half and its generation are kept (from the paper key
  or device that signed us in, sign-up, or the Keybase password checked by a passphrase login);
  never the password or the paper key.
- Teams: the visible and hidden chains are replayed with role rules and generation continuity.
  - The visible tail must be the team's Merkle leaf.
  - The hidden chain must reach the length the server states, and every ratchet in the visible chain must point at a served, matching hidden link.
  - Key seeds are checked against the chain, and the CHAT key is derived with reader key masks.
- Implicit teams: the name is checked against the chain.
- New chats: starting a 1:1 or group chat that does not exist yet creates its implicit team as Go
  does. The team key is boxed only for users who were just loaded fresh and Merkle-anchored, and
  who pass the recipient checks (not reset, with a per-user key). The new team is then loaded
  and verified like any other team before its conversation is created. Users without a per-user
  key (very old accounts) and social assertions (`name@twitter`) are refused.
- Team administration (create a team, add or remove members, change roles, leave) signs team
  links with this device's key as Go does. Removing a member rotates the team key in the same
  link, boxed only for the remaining members' fresh, Merkle-anchored per-user keys; the new chain
  is replayed by our own verifier before it is used. When someone leaves, the server asks the
  remaining admins' clients to rotate the key (CLKR); as an admin we do that rotation, as the
  official clients do.
- Messages: signencrypt signature by the sender's device key, valid at the message time (Go's revocation cutoff). Header/body hash checks, conversation binding, prev/replay checks, and author-only edits. Verified users are cached in memory for 10 minutes; a message from a device or key the cached sender does not have (a device added since) reloads the sender past the cache, Merkle-anchored, at most once every 10 seconds per user (as Go's `CheckKIDForUID`), and is unboxed again. Whenever a user's sigchain or account resets are seen to move (that reload, a profile, or our own `user.key_change` push, which reloads us at most every 30 seconds counted from attempts), that user's failed messages on screen and failed inbox snippets are fetched and unboxed again, and their verified messages on screen are checked again with the same revocation cutoff: one sent after its key was revoked becomes a failure. Cached messages get the same check whenever they are read. A user snapshot never replaces one with more resets or a longer chain. Failures are never cached: the message cache keeps them as stubs fetched again when shown.
- Bots: bot members get the bot label; bot commands are read from the bots' advertisement conversations named by the chat server (`getBotInfo`), and each advertisement must be signed by the bot the server named. Messages for a restricted bot (one the team's signed `bot_settings` say should hear them: its commands, mentions or triggers) are encrypted with the teambot key derived from the team key, as Go does; when needed this device publishes the bot's key for the current generation, signed with the team's signing key and boxed for the bot's per-user key. Restricted-bot settings and roles come from the verified team chain.
- Search in a conversation runs over decrypted, verified messages in memory, paging back through history: through the encrypted message cache first (decrypted chunks on 4 workers, wiped after matching), then the server for what is not cached. No search index is written to disk.
- Search across all conversations (the inbox's *Search* box, then Enter; `kbcli search-all`) works the same way, locally over decrypted data, with no index on disk: first every conversation whose cache reaches its newest message is read from the cache (no network for its messages; 20 conversations of 39,000 messages in ~0.2 s), then, a few conversations at a time and the most recently active first (the official client's priority), what the cache does not hold, from the server. The server sees only what it sees anyway: one inbox request and normal history fetches (the same requests as scrolling back), never the query. Each page is verified like any other; edits, deletes and history deletes are applied; exploding messages are never results. At most 50 hits are kept per conversation (its own search finds more) and the search pauses at 500 (*Continue* goes on); a hit keeps only a short excerpt, wiped when the results are dropped. Pages it fetches are added to the message cache only into free space under the cap (what does not fit is dropped, except its edits, deletes and purges of messages already cached, which always apply): it never evicts history and never makes the cache full, so a cache large enough for every conversation ends up holding them all, and a smaller one keeps what it has (`docs/protocol/cache.md` §5). A conversation that fails is marked and the others go on.
- Attachments: each asset is signencrypted in 1 MiB chunks with its own key and one-time signing key (as Go); downloads check the chunk signatures, the terminal chunk and the ciphertext/plaintext hashes, and a failed or cancelled download removes the partial file. Plaintext is written only to the file you choose (previews stay in memory); S3 endpoints are limited to `https://*.amazonaws.com`.
- Exploding messages (docs/protocol/ephemeral.md), as the official client:
  - This device's ephemeral key (device EK) is signed by its device key; its secret lives only in
    the vault. User EKs are signed by our latest per-user key and boxed to our devices' EKs; team
    EKs are signed by the team's latest key and boxed to the members' user EKs. Every statement is
    checked against the verified sigchain or team, and new keys are made against a Merkle root at
    most 30 seconds old.
  - Pairwise MACs (V4): the header is signed with the shared dummy key (deniability); the sender
    device is authenticated by an HMAC keyed by a DH between its encryption key and ours, which
    must be present and correct.
  - Messages explode at their time on screen and in memory (their text is wiped), and are never
    decrypted afterwards. Expired key secrets are deleted from the vault on Go's schedule (device
    EKs also offline by the local clock, at unlock), and all of them on an account reset.
  - Exploding content stays out of notifications, conversation snippets and reply quotes.
  - Retention policies that force exploding messages (a channel's, or the team's it inherits) are
    followed as Go's sender does: texts and replies explode after the policy's lifetime, or
    sooner if a shorter timer is chosen; the composer shows the policy's lifetime, offers only
    shorter ones and no "Never explode". The policy comes from the server unsigned (as in Go), so
    it can only make messages explode sooner. Attachments (Go makes them exploding) are refused
    in such conversations, and so are sends in paper-key-only mode. Other policies ("Messages in
    this channel will auto-delete after …") are shown read-only; changing policies is not
    supported.

Known gaps, also shown in the app under *About security*:
- **Not yet as strong as the official client:**
  - The hidden team chain's length is stated by the server, not committed in the tree; Go trusts it as well. The hidden chain is anchored only up to the newest ratchet in the visible chain.
  - Team Merkle audits and box audits run in the background as Go's do (S4); a box audit that
    fails twice rotates the team's key, as Go does. Key rotation requests from the server (CLKR,
    e.g. after a member revoked a device) are handled; rotations are always visible links (Go
    uses hidden-chain rotations where supported).
- Exploding messages: the vault file is rewritten in place, so deleted key secrets may linger in
  old disk blocks until overwritten (as with any file deletion). Paper-key-only mode has no
  device EKs: exploding messages can be neither sent nor read there. Bots' ephemeral keys
  (teambot EKs: exploding messages are not keyed for restricted bots) and sending exploding
  attachments (so no attachments in conversations whose retention policy forces exploding
  messages) are not supported yet; new team members get the current team EK only when someone
  next makes one.
- Subteams: chat in them, see them in the team panel, and manage their members as an admin of a
  parent team (implicit admin). Not supported yet: creating, renaming or deleting subteams, and
  granting admin in a team that has subteams. Conflicted copies of implicit teams are shown with
  the official "(conflicted copy …)" name and can be read.
- Joining teams: request access by team name, or accept a modern Keybase invitation link
  (Seitan v3). Private teams need admin approval; open teams and accepted invitations may
  still wait for an admin's device to provide keys. Membership stays pending until the app
  verifies the team chain and chat access. Admins can also add a Keybase username directly.
  Issuing invitations and accepting email, phone or legacy invitation tokens are not supported.
- Not supported yet: deleting or resetting an account, changing the password or email, and video/audio playback of attachments.
- Legacy and edge cases (S3): V1 messages are verified byte-exactly (Go's canned vectors);
  KBFS-upgraded conversations read their pre-upgrade messages with the team's stored KBFS keys;
  public chats can be read and posted to; messages signed by a user's earlier incarnation are
  accepted with a warning; reset members are shown with the official notices. Not supported:
  pure KBFS conversations (never upgraded to an implicit team), public KBFS-upgraded
  conversations, and letting reset members back in ("Let them in").

## Dependencies and supply chain

- **Pinned:** every dependency comes from crates.io and `Cargo.lock` records each one's SHA-256 checksum. `nix build` vendors exactly those crates through `cargoLock.lockFile = ./Cargo.lock`, so it verifies the same checksums and nothing floats. `deny.toml` rejects any other registry and every git source.
- **Kept small:** default features are off wherever they pull in code we don't use. iced uses `tiny-skia` (no wgpu) and `image-without-codecs`. The GUI hands iced decoded RGBA only, and the `image` crate is built with PNG, JPEG, GIF and WebP decoders and nothing else. `kbcore`'s `decode()` also refuses any other guessed format, so untrusted attachments never reach another decoder. Local time is `jiff`, not `chrono`.
- **Established over newest:** we prefer versions that have been out for a while. `Cargo.lock` holds crates to releases at least about 30 days old wherever a release that old is compatible. The exceptions, because security fixes win over the age rule: releases that fix a RustSec advisory (`url`, `serde_json`); pgp 0.22.1 (strict Ed25519 verification, and linear, bounded armor parsing, both used by `kbcore/src/pgp.rs`); h2 0.4.21 (never HPACK-indexes headers marked sensitive, such as our session token); tokio 1.54.2 (runtime panic-safety fixes); rustls 0.23.49 (TLS stack, write-path error handling). Also excepted: crates whose older compatible releases are yanked or broken (`pin-project-lite`, `ab_glyph`/`owned_ttf_parser`), and a few crates whose required major version is recent. Desktop notifications use notify-rust 4.18 on zbus 5 (held with `~4.18.2`), not zbus 6 (Oct 2026): zbus 6 brings brand-new crates (`zocket`, `zruntime`, `zbus_utils`). `deny.toml` bans zbus 6 and those crates, so `cargo update` cannot pull them back in. Moving to zbus 6 needs an explicit decision. For the same reason `jiff` stays on 0.2 instead of 1.x (Nov 2026). Running `cargo update` wholesale undoes this, so update crates one at a time (`cargo update -p <crate> --precise <version>`).
- **Checks** (`nix develop` provides both tools):

  ```sh
  cargo deny check          # advisories (RustSec), licenses, bans, sources: must pass
  cargo audit               # RustSec advisories over all of Cargo.lock: must pass
  python3 packaging/collect-notices.py --check # locked GUI redistribution notices
  ```

  `cargo deny` checks the Linux graph that is actually compiled. `Cargo.lock` lists a few more crates: Windows/macOS-only crates, and iced's wgpu renderer, which cargo locks because of a weak feature but never builds. `cargo audit` reads the whole lock file, so it also sees `lru` (RUSTSEC-2026-0253, unsound), which is only reachable through wgpu's text renderer and is not compiled here; `.cargo/audit.toml` ignores it along with the advisories below.
- **Ignored advisories** (`deny.toml` gives each one's reason):
  - `RUSTSEC-2026-0620` (curve25519-dalek 4.1.3, AVX-512 backend bug): in 4.x the AVX-512 backend is compiled only when `build.rs` detects a nightly rustc. We build on stable (nixpkgs), which gets the unaffected serial/AVX2 backends. pgp 0.22 (the latest) still requires 4.x.
  - `RUSTSEC-2023-0071` (rsa, Marvin timing attack) and `RUSTSEC-2026-0387` (crypto-bigint 0.5, timing): both come only through `pgp`. `kbcore` uses `pgp` only to parse public keys and verify signatures (`src/pgp.rs`). Nothing decrypts or signs, and no secret key exists outside a test, so these operations never handle secret data. pgp has no feature that drops RSA, X448 or the ECDSA curves.
  - `RUSTSEC-2026-0370`/`0371`/`0372` (zvariant, zbus_names, zvariant_derive "unmaintained"): zbus 6 absorbed them. We stay on zbus 5 on purpose (see above). They only encode and decode D-Bus messages on the local session bus.
  - `RUSTSEC-2026-0192` (ttf-parser unmaintained): comes in through iced 0.14 → cosmic-text and only parses system and bundled fonts.
- **Build tools:** the portable build adds `zig` and `cargo-zigbuild` from nixpkgs as build tools only; it adds no crates.
- **Redistribution notices:** `packaging/THIRD-PARTY-NOTICES.txt` includes the full published license and notice files for a conservative superset of the GUI's normal/build dependencies on both packaged Linux architectures, including nested notices. For packages that omit a license file, versioned fallbacks in `packaging/notices/` record their sources and hashes. The generator verifies cached crate archives against `Cargo.lock`; it performs no build or network access. After a dependency update, run `python3 packaging/collect-notices.py`, review the diff and commit it. Both Nix packages fail the build if these notices are stale, and install them alongside the application, Keybase-derived code, font and emoji licenses. The compiler's own standard-library notices are copied at packaging time; portable packages also include Zig's statically linked libunwind license. Keep these files with redistributed binaries. MPL components' exact unmodified source archives are linked in the notices.
- When adding or upgrading a dependency, run all three checks. Prefer crates that are already in the tree, and look at the diff of `Cargo.lock` (`cargo tree -d` lists duplicate versions).

## Layout

- `crates/kbcore`: protocol core (crypto, msgpack, api, merkle, user, puk, team, teamops, impteam, channels, rpc, chat, vault, client) and `kbcli`.
- `crates/kbgui`: the iced GUI (`rustkeybase` binary). `backend.rs` is the UI-facing interface; `real.rs` implements it on top of `kbcore::client::Client`; `markdown.rs` parses chat markdown like the official client. `selectable.rs` draws message text: iced's rich text plus a mouse selection (drag, double-click for a word, triple-click for all), copied with Ctrl+C or the right-click *Copy*; text reaches the clipboard only on one of those. A message's hover bar also has *Copy text* (the markdown as sent) and *Copy link* (`keybase://chat/<team>#<channel>/<id>` or `keybase://chat/<user>,<user>/<id>`, the official client's format); such links in a chat open that conversation (if it is in your inbox) at the message (`app/links.rs`). `icons.rs` draws original application icons from simple geometry; linked services use text abbreviations instead of logos. Embedded fonts: Figtree (SIL OFL, `crates/kbgui/assets/fonts/Figtree-OFL.txt`), Source Code Pro for code (SIL OFL, `SourceCodePro-OFL.txt`) and Noto Color Emoji (SIL OFL, `NotoColorEmoji-OFL.txt`); `nix build` installs the license files under `share/licenses/rustkeybase/`.

The bundled Noto Color Emoji font is from noto-emoji v2.051 (10.7 MB, SHA-256 `72a635cb3d2f3524c51620cdde406b217204e8a6a06c6a096ff8ed4b5fd6e27b`). `RUSTKEYBASE_EXTRA_FONTS=<dir>[:<dir>…]` replaces it with fonts from those directories; an empty value disables the bundled emoji font.

The emoji table in `emoji/data.rs` is generated from pinned emoji-datasource 16.0.0 (MIT) and CLDR 46 annotations (Unicode-3.0). Their notices are bundled under `assets/emoji/` and installed with the package. The picker supports standard shortcodes, categories, search and skin tones.
- `docs/PLAN.md` holds the plan; `docs/protocol/*.md` are the protocol notes extracted from the upstream Go source.

## Follow-ups

- Attachments: resuming interrupted uploads, aborting the multipart upload on cancel, and pasting from the clipboard.
- Message cache: keeping attachment thumbnails; a search index (a plain scan of 20,000 cached messages takes ~0.15 s, of 39,000 in 20 conversations ~0.2 s, see `docs/protocol/cache.md` §7).

## License

Original project code is MIT, see `LICENSE`. Keybase-derived material and test fixtures
retain the BSD notice in `LICENSE-KEYBASE`. Embedded fonts keep their own licenses
(listed above). The packaged distributions include these notices.
