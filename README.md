# rustkeybase

rustkeybase is a standalone Keybase chat client written in Rust: **one binary, no Go daemon, no GUI↔service split.**
It speaks the Keybase protocol itself. It verifies sigchains, team chains, and message signatures and encryption, and its desktop UI is modelled on the official client.

- **CPU rendering only:** iced uses the `tiny-skia` software renderer, so there is no GPU and no wgpu. It works in QubesOS AppVMs and over remote displays.
- **Mandatory password:** on first start you choose a password. All local state lives in one Argon2id + XChaCha20-Poly1305 vault: account, paper key, identity pins and chain tails. No password, no data.
- **No plaintext chat on disk:** messages are kept only in memory.
- **Private notifications:** desktop notifications leave the encrypted vault, so Settings offers full preview, sender only (the default) or none. Nothing is notified while locked.
- **Nothing slow blocks the UI:** every network operation is async with a timeout. A conversation that fails to load is marked on its own and doesn't block the others. Identity proofs (twitter, github, …) are never fetched.

## Build & run

```sh
nix build .            # → ./result/bin/rustkeybase
nix run .
nix develop            # cargo, clippy, rust-analyzer; sets LD_LIBRARY_PATH for winit
cargo run -p kbgui     # inside nix develop
```

Dev and test CLI (no GUI): `cargo run -p kbcore --bin kbcli -- <login|user|team|inbox|read|send|reply|edit|delete|react|older|typing|mark-read|watch>`. Credentials come from `KB_USER` / `KB_PAPERKEY`, or from a no-echo prompt.

`RUSTKEYBASE_MOCK=1` runs the GUI against in-memory fake data. `RUSTKEYBASE_THEME=dark` starts the dark theme.

## Logging in

v1 logs in with your **username + paper key** and acts *as that paper-key device*. Nothing is written to your sigchain. You can create a paper key with `keybase paperkey` in the official client, or in Settings → Devices. If you revoke the paper key, this client loses access.

## Security model (v1)

What is verified:
- TLS: only the pinned Keybase CAs are trusted, never the system roots.
- Users: full sigchain replay, signature checks, sibkey/subkey/revocation handling, and the uid↔username binding.
- Per-user keys: the boxes are opened, and the derived public keys are checked against the chain.
- Teams: the visible and hidden chains are replayed with role rules and generation continuity. Key seeds are checked against the chain, and the CHAT key is derived with reader key masks.
- Implicit teams: the name is checked against the chain.
- Messages: signencrypt signature by the sender's device key, valid at the message time (Go's revocation cutoff). Header/body hash checks, conversation binding, prev/replay checks, and author-only edits.

Known gaps, also shown in the app under *About security*:
- **No Merkle-tree anchoring.** The client pins on first use instead: the eldest key per user, the genesis link per team, and monotonic chain tails. The server could present a coherent fake identity for a user or team this client has never seen.
- Not supported yet: creating new conversations or teams, attachment download, exploding messages, public chats, legacy (V1/KBFS-keyed) messages, subteams, search, and provisioning a real device.

## Layout

- `crates/kbcore`: protocol core (crypto, msgpack, api, user, puk, team, rpc, chat, vault, client) and `kbcli`.
- `crates/kbgui`: the iced GUI (`rustkeybase` binary). `backend.rs` is the UI-facing interface; `real.rs` implements it on top of `kbcore::client::Client`; `markdown.rs` parses chat markdown like the official client. Embedded fonts: Figtree (SIL OFL, `crates/kbgui/assets/fonts/Figtree-OFL.txt`), Source Code Pro for code (SIL OFL, `SourceCodePro-OFL.txt`) and the Keybase icon font (`kb-LICENSE.txt`); `nix build` installs the license files under `share/licenses/rustkeybase/`.
- `docs/PLAN.md` holds the plan; `docs/protocol/*.md` are the protocol notes extracted from the upstream Go source.

## Follow-ups

- Provisioning a real device (sibkey + subkey + PUK box) instead of using the paper key directly.
- Starting new conversations (implicit-team creation), attachments, and exploding messages.
- Merkle verification.
- An opt-in encrypted message cache.
- A profile panel with lazy, non-blocking identity-proof checks.
