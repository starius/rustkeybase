# Encrypted local message cache

rustkeybase keeps an encrypted copy of verified chat history on disk, so a conversation with
thousands of messages reopens from disk, and search reads deep history locally, instead of
downloading and verifying everything again. It is on by default; Settings → *Local storage*
turns it off (the files are deleted at once) or clears it. `kbcli cache-status`, `kbcli
cache-clear`. Code: `crates/kbcore/src/msgcache.rs` (storage), `crates/kbcore/src/client/cached.rs`
(how the client reads and fills it).

The official client has the same kind of store (`go/chat/storage`: blocks of 100 messages per
conversation, encrypted with a key derived from the device, messages stored after unboxing).
This is a separate design with the same idea and stronger rollback rules.

## 1. Files and keys

- Directory `<vault file>.cache/` next to the vault (`vault.bin.cache/` by default), mode 0700;
  every file 0600, written as the vault is: a fresh temp file (`O_EXCL`), fsync, rename, fsync
  of the directory. Only the process holding the vault's lock (`<vault>.lock`) touches it.
- **Cache key:** 32 random bytes generated once and stored *inside the vault*
  (`VaultState.cache.key`). A password change re-encrypts only the vault; the cache needs no
  rewrite. Locking drops the key and everything decrypted with it. *Clear cache* and turning the
  cache off delete the files and the key (a new key is made when it is used again).
- **Files:** `manifest` (the index) and one file per chunk, named by 16 random bytes (hex).
  A chunk holds one conversation's messages with ids in `[256·k, 256·k + 255]` (block `k`).

### 1.1 Sealing

```
file      = "RKBCACHE" || format(1) || kind(1) || gen(8, BE; manifest only, else 0) || nonce(24) || ct
plaintext = len(4, BE) || deflate(payload) || zero padding
ct        = XChaCha20-Poly1305(cache key, nonce, plaintext,
                               AAD = header || nonce || context)
context   = "manifest" || uid                                         (manifest)
            "chunk" || uid || conv id || block(8) || version(8) || file name   (chunk)
```

- Compressed first (flate2, raw deflate), then encrypted, with a fresh random nonce per write.
- The AAD binds format version, kind, account uid, conversation id, block number and the
  chunk's version (a per-block counter from the manifest), so a chunk cannot be moved to another
  account, conversation or position, or replayed as an older version of itself.
- The manifest also records each chunk file's SHA-256: a chunk replaced by any other file (an
  older copy included) is rejected before decryption.
- **Padding:** the compressed payload is padded to a multiple of 4 KiB (manifest: 4 KiB too).
  Sizes on disk then reveal message volume only to 4 KiB.

### 1.2 Manifest and rollback protection

The manifest (msgpack, sealed as above) holds, per conversation: the cached id range, the chunk
list (file, version, size, hash, record count), pending superseder links (§3.2), purge marks,
access statistics for eviction (§5), and the manifest's **generation**.

The vault holds the current generation (`VaultState.cache.generation`). A commit:

1. writes the new and rewritten chunks under fresh names (fsync each, fsync the directory);
2. saves `generation + 1` in the vault (the vault's own atomic write);
3. writes the manifest with `generation + 1`;
4. deletes the files the manifest no longer names.

On open, a manifest whose generation is not the vault's is refused and the whole cache is
deleted (key kept). Restoring older cache files — a manifest from before a deletion, or chunks
that still held a deleted message — therefore never brings anything back: the old manifest's
generation is lower than the vault's, and an old chunk's hash and version are not the
manifest's. A crash between steps 2 and 3 looks the same and also costs the cache, never
correctness. Files the manifest does not name (a crash before step 2 or 4) are deleted on open.

Limit: restoring the vault file *and* the cache together to an earlier snapshot restores that
snapshot (as it restores any vault state); the vault password is still needed to read it.

A chunk that fails to authenticate or decode is dropped with everything older of its
conversation (the range shrinks to the part above it); those messages are fetched and verified
again from the server when needed.

## 2. What is stored

Per conversation, one contiguous range of message ids `[lo, hi]` ending at the newest message
synced, with a record for every message the server has in it:

- **Messages:** verified, decrypted, non-exploding messages, as unboxed: header data (sender
  uid, device, names from the verified sigchain, signed time, hashes and prev pointers, outbox
  id, bot uid), the body (text, edit, delete, reaction, headline, join/leave, system,
  delete-history, attachment metadata) and the ids of the messages that supersede it.
  Attachment metadata includes the asset keys (as Go stores it) so a cached message can be
  downloaded; file contents and previews are never stored.
- **Stubs** (no content): exploding messages (id, time, explosion time) and messages that
  failed to unbox or verify (id, time). They are fetched and unboxed again whenever their page
  is shown.
- **Never stored:** exploding messages, their edits and reactions, any plaintext of a message
  that did not verify, and nothing at all of a conversation whose retention policy forces
  exploding messages (its cache is deleted when the policy is seen).

**Verification.** Cached messages were verified when they were first received (signature,
sender key valid at the message time, header/body hashes, conversation binding, prev chain
within the pages checked together) — as Go's local storage, they are not verified again when
read. What depends on what is known now is redone: when a conversation is synced, the senders
of the shown messages are loaded (Merkle-anchored, as usual) and a message whose device was
revoked since (or whose sender reset since) gets the same warning a fresh unbox gives ("sent
from a device that has since been revoked"). Go keeps the warning as computed when the message
was stored (`SenderDeviceRevokedAt`, `ResolveSkippedUnboxed` only for skipped messages); this
is stricter. The first display from disk (before the sync) shows the stored flags.

Cached messages enter the conversation's thread index like downloaded ones, so newer pages
must agree with their hashes (replays and forks are still detected across pages).

## 3. Keeping it current

### 3.1 Sync

Opening a conversation shows the newest cached page at once (`Client::thread_cached`, no
network, rendered without the team for the moment), then syncs (`Client::thread`): the newest
server page and older ones until the cached top `hi` is reached; only messages above `hi` are
unboxed and verified. Every change to old messages (edit, delete, reaction, delete-history) is
itself a new message, so syncing every message after `hi` brings every change to the cached
range. If more than 50 pages (5,000 messages) arrived since, the old range is dropped and the
cache starts again from the new messages (the gap is not trusted to be complete).

Pages fetched for scrolling, jumping, search and edits are stored when they join the range
(overlapping or adjacent); a page that does not touch it (a jump far back) is not stored.
Pushed messages extend the range when they follow `hi`; a pushed delete always purges.

### 3.2 Applying changes (rewrite, not mark)

On each store, in id order:

- **Edit, reaction, attachment upload:** the target's record gets the superseder's id (its
  chunk is rewritten). An edit by the author that is the target's newest superseder also
  replaces the stored text (as Go's storage does), so words edited away do not stay in the
  chunk. For a target below `lo` the link is kept in the manifest and attached when the target
  is stored (it is then stored as the server sends it and rendered with the edit).
- **Delete:** an authorized delete (the target's author, or an admin of a named team, as
  `render` decides) replaces the target's body with "deleted": its chunk is rewritten without
  the text. An unauthorized one is linked like an edit, so the thread shows the warning.
- **Delete history** (by an admin): every record below `upto` (but deletes, the TLF-name message
  and history deletes) is purged, and the mark is kept so older pages stored later are purged
  too.
- **Retention:** the conversation's `expunge.upto` from the inbox purges like a history delete;
  an *expire after* policy purges cached messages older than its age at every sync.
- **Leaving / removal / team removal / reset conversations:** a conversation that is no longer
  in the inbox (or whose membership is not active) is deleted from the cache.
- **Account:** logging out deletes the cache directory; a revoked device or a reset of our own
  account deletes it too. Locking drops the key and all decrypted state from memory.

Rewritten chunks contain only live records, so there is no dead space to compact.

## 4. Reading

- Thread pages (`thread`, `older`, `newer`, `around`) are served from the range when they lie
  in it, else from the server (and stored). A page from disk is rendered with its superseders,
  the superseders' deletes and the replies' parents, all from their records.
- **Search** reads the range from disk (pages of 1,024 ids, chunks decrypted in parallel on at
  most 4 blocking workers, stopping when the search is cancelled), rendered exactly as thread
  pages, then continues on the server below `lo` and stores what it fetches. Decrypted buffers
  are zeroized after use; messages kept for rendering are wiped as before. An inverted index
  was not built: a linear scan of 20,000 cached messages takes ~0.15 s (§7), and an index
  would be more plaintext-derived data on disk.
- The preview shown before the sync leaves out what is not stored (exploding messages' ash
  lines, messages that failed to verify): the synced page shows them.

## 5. Size cap and eviction

The cap is 1 GiB of chunk and manifest bytes. After a commit that leaves more, chunks are
evicted until 90% of the cap remain.

- **Protected:** the newest 4 chunks (up to 1,024 messages) of every conversation. Only if they
  alone exceed the cap are whole conversations evicted, least recently opened first.
- **History** goes oldest chunk first within a conversation (the range stays contiguous), and
  across conversations by **GreedyDual-Size-Frequency**: a candidate chunk (the oldest one of
  each conversation) has priority `H = L + F · C / S`, where `F` counts the conversation's
  opens and searches, `C` is the chunk's message count (the cost of fetching and verifying it
  again), `S` its size in KiB, and `L` the inflation value: `L` is set to the `H` of each evicted
  chunk, and a conversation's base is set to `L` when it is used. The lowest `H` goes first.

Why: a plain LRU lets one deep search through an old, large conversation push out the history
of the conversations used every day. GDSF keeps frequently used conversations, ages the
ones no longer used (their base stops rising with `L`), prefers to drop bytes that are cheap to
fetch again (large chunks with few messages, e.g. long texts) and never touches the recent
tail of any conversation, which is what reopening shows first. Evicted history is fetched and
verified again from the server when it is scrolled to or searched.

## 6. What disk access reveals

Someone who can read the files (without the vault password) learns: that the cache exists, the
number of chunks, each chunk's size to 4 KiB, file times (when
conversations were active or synced) and the manifest's size. Not: conversation ids, names,
senders, message counts, text or attachment names (all inside the encryption).

## 7. Measurements

`cargo test -p kbcore --release cache_speed -- --ignored --nocapture` (`chat::tests`): a
conversation of 20,000 verified fixture messages of chat-like text (3–30 words), the server
simulated as 100 ms per page (as `RUSTKEYBASE_MOCK_LATENCY_MS=100`; the GUI mock does not go
through kbcore, so it is not used), unboxing on 4 workers:

| | cold (server) | warm (cache) |
|---|---|---|
| open: newest 50 messages shown | 106 ms (one page) | 4 ms (opening the cache included) |
| search of the whole history | 22.2 s (200 pages) | 0.16 s (20 pages of 1,024 ids) |

Filling the cache with the 20,000 messages took 0.8 s; on disk 2.25 MB in 79 chunks (112
bytes per message, padding included).

Live (test account, 1:1 conversation of ~140 messages, a fresh `kbcli history` process):
the cached preview took 1–4 ms; the synced first page ~1.3 s both cold and warm, since a fresh
process spends it loading and verifying the team and users, which the cache does not hold.
In the GUI after a restart, the cached messages were on screen 0.25 s after the click; the
synced view (with an edit, a delete and an exploding message made meanwhile) followed.
