# rustkeybase — plan (v1)

A standalone Keybase chat client in Rust. It is one binary with no Go daemon and no GUI-to-daemon split. Protocol references are `docs/protocol/{auth-keys,teams,chat}.md`. The Go source is at `/home/user/src/keybase-client` and the vendored Go modules are at `/home/user/src/kb-gomod`.

## Goals
- Chat GUI that looks and behaves as close as practical to the official desktop client: left inbox (conversation list with unread badges), right thread view, composer at the bottom, Keybase palette and typography.
- Works great in QubesOS: CPU rendering only by default (iced with the `tiny-skia` renderer through softbuffer, wgpu not compiled in). No GPU is needed, and it is cross-platform (X11, Wayland, Windows, macOS).
- Nothing slow blocks the UI. Every network operation is async with a timeout, and failures are shown per item. Identity-proof checks (twitter, github, …) are never on the critical path. v1 does not fetch remote proofs at all; a later profile panel will check them lazily and in the background.
- Similar security guarantees to the official client for what v1 does (see "Verification"), except no Merkle anchoring in v1: the server could substitute a coherent fake identity (eldest key + chain) for a user/team the client has not pinned yet. Mitigation in v1: TOFU pins in the vault — per uid the eldest KID, per team id the genesis (seqno 1) link hash — plus the highest verified (seqno, link hash) tail per user/team chain (visible and hidden) to detect rollback; disclosed in the UI.
- A mandatory local password: the app has nothing usable on disk without it.
- `nix build .` produces the binary; a dev shell is also provided.

## Non-goals for v1 (follow-ups)
- Provisioning a real new device. In v1 the app operates as the user's **paper-key device**, following the `engine/login_oneshot.go` model: nothing is posted to the sigchain. Done in F2 (`docs/protocol/auth-keys.md §3.3`): the login now provisions a device with the paper key; acting as the paper key remains as an explicit choice.
- Creating new conversations or implicit teams, and team admin. v1 uses conversations that already exist, both implicit-team 1:1/group chats and team channels.
- Attachments (shown as a placeholder with the filename), exploding messages (placeholder), reactions (shown read-only if cheap), search, KBFS, wallet, git, bots.
- Merkle-tree checks, team audits, box audits and hidden-chain ratchets. These gaps are documented and shown in an "About security" dialog.
- Legacy V1 chat boxes and KBFS-era TLF keys (shown as "unsupported message").

## Architecture
Cargo workspace:
- `crates/kbcore`: library with no GUI dependencies.
  - `crypto`: Ed25519, NaCl box and secretbox, scrypt paper-key derivation, KIDs, `NaclSigInfo`, HMAC derivations, signencrypt (chat V2).
  - `msgpack`: helpers over `rmp-serde`/`rmpv` that accept both bin and array forms when decoding and write minimal, canonical encodings.
  - `api`: HTTPS JSON client (reqwest with rustls; the root store is **only** the pinned Keybase CA) and NIST session tokens.
  - `user`: user lookup and sigchain replay (sibkeys, subkeys, revokes, PUK links), plus PUK secrets fetch and the prev chain.
  - `team`: `team/get`, visible and hidden chain replay, PTK seeds, application keys with RKM.
  - `rpc`: framed msgpack-rpc over TLS (pinned API CA plus KBFS CA) with ping/reconnect and push dispatch.
  - `chat`: remote RPC types, inbox and thread fetch, V2 unbox and box, supersede and edit/delete application, push of new messages.
  - `vault`: the encrypted local store.
  - `client`: a façade that the GUI uses (async, cancellable, event stream).
  - bin `kbcli`: a dev and test CLI (`login`, `inbox`, `read <conv>`, `send <conv> <text>`, `watch`) for live end-to-end tests without the GUI.
- `crates/kbgui`: bin `rustkeybase`, an iced 0.14 app (Elm architecture). It talks to `kbcore::client` only through messages and subscriptions.

Concurrency: tokio. Each conversation's keys and users are resolved independently, so one slow or failed team or user load only marks that conversation as errored. Users and teams are cached in memory with in-flight request de-duplication.

## Local storage and password
- First run: the user chooses a password, which is mandatory with a minimum length of 8 and a confirmation. Every later start asks for it; without it the app shows nothing and does nothing.
- Key derivation is Argon2id (64 MiB, t=3, p=1, random 16-byte salt) giving a 32-byte vault key. The file `vault.bin` holds a header (magic, version, KDF params, salt) followed by a fresh random 24-byte nonce (new on every save) and XChaCha20-Poly1305 of the msgpack state, with header+nonce used as associated data. TOFU pins (user eldest KIDs, team genesis-link hashes, highest verified chain tails) also live in the vault.
- The state holds username, uid, device id, our device's secret keys (F2; or the paper-key phrase in paper-key-only mode, or while provisioning is unfinished) and the last-seen hints. Everything goes through `zeroize` and is written atomically (write to a temp file, fsync, rename), with 0600 permissions under the XDG data dir.
- **Chat messages are never written to disk in v1**, not even encrypted. They live in memory only. A follow-up may add an opt-in encrypted message cache under the same vault key.
- Changing the password re-encrypts. "Log out" deletes the vault.

## Verification (v1)
- TLS: pinned Keybase CA roots only.
- User: replay the full sigchain from `sig/get` (c3=1). Verify every link signature and the prev hash chain, track sibkey, subkey and revocation state, and require that the signer is an active sibkey. Fail closed on unsupported link kinds that affect keys (PGP-signed, `revoke.sig_ids` until implemented). The eldest key and chain tail are server-asserted because Merkle checks are deferred.
- Our own device: its signing KID must be a live sibkey, and its encryption KID a live subkey of the same device, in our Merkle-anchored sigchain (checked at every start and self refresh).
- PUK: open the boxes with the paper-key DH key, check that the derived public keys equal those in the user's sigchain `per_user_key` links, and walk the prev chain.
- Team: replay the visible chain and the hidden chain (signatures, prev hashes, signer role rules, generation continuity 1..N across visible and hidden). Check that the PTK seed-derived public keys match the chain, and apply the RKM for the CHAT app key. In addition to Go, require hidden-link signers to have writer+ role at the authenticated parent (visible-chain) position, and require `inner.p` seqno/hash/type to match the loaded visible chain (as `CheckParentPointersOnFullLoad`).
- Chat unbox (V2): open with the right generation key, verify the signencrypt signature by the sender's device signing key, and require that key to belong to the sender's device and to have been valid at `serverHeader.ctime`: reject when `revokedAt <= ctime` (Go's cutoff); show a warning on otherwise valid messages from keys revoked later. Verify header and body hashes and the header's conv triple and tlfid against the conversation. Additionally, edits and deletes must come from the original author, or the GUI shows them as unverified and does not apply them.
- Public chats (an all-zero key) are shown as public.

## Milestones (each is a commit or small series, reviewed by Codex before moving on)
- **M0**: scaffold the workspace, `flake.nix` (crane or `rustPlatform.buildRustPackage` with `Cargo.lock`), and an iced window with the tiny-skia renderer. `nix build .` works.
- **M1**: `crypto`, `msgpack` and `vault` with unit tests, including the paper-key derivation against known values (the official client's paper key/KID for test account A).
- **M2**: `api`, NIST and user sigchain replay. Live: `kbcli login` passes `sesscheck`, loads self and verifies the paper key device. PUK secrets are fetched and verified.
- **M3**: `team` with hidden chain, PTK and the CHAT app key. Live: load the implicit team for conversation A,B.
- **M4**: `rpc` and `chat` read path. Live: `kbcli inbox`, then `kbcli read` decrypts the message B sent.
- **M5**: send (box V2) and push. Live: `kbcli send`, read by the official client, and `watch` receives B's new messages.
- **M6**: GUI with unlock/setup, login (username plus paper key), inbox, thread, composer, unread markers, mark-as-read, error banners, light and dark palettes.
- **M7**: polish, README, security notes and the follow-ups list.

## Testing
- Unit tests for crypto with vectors (from Go source tests / `keybase-test-vectors` where applicable).
- Live tests use two throwaway accounts created for this project: A with a paper key used by rustkeybase, and B using the official CLI as the peer. Live tests are manual and opt-in (`kbcli`), never run in `nix build`.
