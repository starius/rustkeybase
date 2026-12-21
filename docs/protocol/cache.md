# Encrypted local message cache

rustkeybase keeps an encrypted copy of verified chat history on disk, so a conversation with
thousands of messages reopens from disk, and search reads deep history locally, instead of
downloading and verifying everything again. It is on by default; Settings → *This computer*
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
- `format` is 2. Files of another format are refused: a cache of an older format (1 kept the
  text of every edit) is deleted when it is opened, as a manifest of the wrong generation is.
- The manifest also records each chunk file's SHA-256: a chunk replaced by any other file (an
  older copy included) is rejected before decryption.
- **Padding:** the compressed payload is padded to a multiple of 4 KiB (manifest: 4 KiB too).
  Sizes on disk then reveal message volume only to 4 KiB.

### 1.2 Manifest and rollback protection

The manifest (msgpack, sealed as above) holds, per conversation: the cached id range, the chunk
list (file, version, size, hash, record count), pending superseder links (§3.2), purge marks,
access statistics for eviction (§5), and the manifest's **generation**.
The named field `ranges_v2` replaces `convs`, whose ranges could cover messages never
stored during an overlapping tail sync. On upgrade the old ranges are ignored and their
chunks collected. The separate `kept` field retains purge marks and delete tombstones.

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

Commits, opening, clearing and turning the cache off are serialized and each runs to
completion in its own task (a commit started before a lock still saves its generation; none
starts after). A commit that fails — a chunk that cannot be written, a vault write that fails
— deletes the cache and forgets its key (fail closed): a change that could not be saved, such
as a delete, is never undone by what stays on disk. If neither the key nor the files can be
removed, the cache stays unusable for the rest of the unlocked session (not opened again;
every use retries the deletion). Limit: if the vault and the disk both refuse writes until
the app restarts, the old cache is trusted again after the next unlock. Turning the cache off saves the setting
(and drops the key) before deleting the files. Every blocking worker that holds the key or
decrypted chunks holds a shared fence that locking waits for, so none outlives the unlocked
state; the preview returns nothing once a lock has started.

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
  delete-history, attachment metadata) and the ids of the messages that supersede it. An
  edit keeps its text only while it is needed (§3.2); otherwise only its target id, sender and
  header data remain.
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
is stricter. The cached body also retains the id of the edit whose text it holds. That
edit is loaded and checked with it, even when it lies outside the visible page or search
range. If the edit no longer verifies, the derived plaintext becomes a failure stub in
memory and on disk. A failure stub retains its applied-edit dependency, and stripped edits
retain their target, author and header hash: fetching the original alone cannot undo a
known edit. Missing edit identity leaves the target unavailable. A verified newer author
edit can replace it; unrelated or forged changes never invalidate a target merely by
naming its id. Deletes, history deletes and retention marks remain in force.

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
  chunk is rewritten). The newest edit by the target's author (other superseders, such as later
  reactions, do not matter) also replaces the stored text (an attachment's caption), and the
  record remembers which edit it holds. For a target below `lo` the link is kept in the
  manifest; when the target is stored later, its cached superseders are applied before it is
  written (the newest authorized edit's text, or the delete). Upstream Go keeps the original
  body and every edit with its text, and only updates `SupersededBy`; this is stricter: words
  edited away never stay in a chunk.
- **Edit texts:** an edit's own record keeps its text only while it is needed: while it is the
  newest edit by its sender of a target that is not cached (below the range, or a stub to fetch
  again; whose message it is, and so which edit is authorized, is not known yet) and that no
  known delete removes. Every other edit is **stripped** (text removed, `stripped` set): the
  target is cached (its newest authorized edit is applied to it, the others never apply), a
  newer edit by the same sender replaced it, or the target was deleted or purged (Go's delete
  also deletes the message's edits). This is rechecked after every store, in whatever order
  targets, edits and deletes arrive, so a server copy of an edit fetched again (which has its
  text) is stripped again, as is an edit whose target arrives later. When the chunk holding a
  target is evicted, the newest edit it holds gives the text back to that edit's record (it is
  needed again to show the target fetched from the server); eviction then checks the sizes
  again and goes on until the cap's low-water mark is kept with those texts written. A link to
  a target below `lo` dropped at the pending cap (20,000 targets) strips its edits and turns
  its uploads into stubs (they can no longer be found from the target; an upload is not
  deleted, it is fetched again when shown). A target stored while its newest authorized edit
  not yet applied has no text here (stripped, e.g. after the cap dropped its link and the
  server names it again) is not stored with its original text: it stays a stub until it is
  fetched again with that edit. The uploads of a deleted
  attachment are purged — also while it is not cached, when a known delete removes it for the
  upload's sender — and an edited attachment's uploads lose their caption. If the edit a
  target holds is deleted on its own (by its sender; no client does this, deletes name the
  message with its edits), the target's text goes and it becomes a stub fetched again when
  shown, together with its stripped edits (the server's copies have their text), so the
  surviving edits apply to it again. One rule decides what is fetched again, for thread pages,
  the parents they quote and search alike: the stubs among the records read (search: failures
  only; exploding messages never match) and the stripped edits of those stubs. A stub fetched
  again is shown (or searched, or quoted) only if every one of those edits came back verified
  and is the edit the cache knew: message ids are not signed, so a copy must be an edit of the
  same target by the same sender with the same header hash (kept in the stripped record), or
  that edit deleted since — a copy without its body counts as deleted only with proof (a
  verified delete of it by its sender among the fetched messages, or a tombstone the cache
  keeps that removes it), since the server also leaves bodies out without any delete; another
  message under its id is neither stored nor applied.
  Otherwise — an edit missing or refused, the stub itself left out, the fetch failing — the
  stub is shown as "message not available" (a placeholder, so a quote of it never falls back
  to fetching the original); what its edits edited away is never shown as current. Pages read from the cache give a stripped edit its target's current text in memory
  when the target is among them (`render` then shows it as edited, as before) and leave it out
  otherwise. If the chunk holding a target is damaged, its stripped edits stay stripped and the
  message is shown as the server sends it.
- **Delete:** an authorized delete (the target's author, or an admin of a named team, as
  `render` decides) replaces the target's body with "deleted": its chunk is rewritten without
  the text. An unauthorized one is linked like an edit, so the thread shows the warning. The
  delete record keeps whether its sender was an admin, so it can be applied to a target that
  arrives later. Every verified delete also leaves a **tombstone** in the manifest
  (target id, deleters, admin flag; no content). A conversation's tombstones and purge mark
  live in a small record apart from its cached range, created when the conversation is first
  cached (even with nothing deleted yet), so evicting chunks or the whole
  conversation, a damaged chunk or a range started over do not lose them; they go only when
  the conversation is left or cleared (or with the whole cache). A target outside the range
  gets one too. Claims are kept per deleter: a delete by someone who may not remove a cached
  target is not kept, and for a target not cached every claim is (up to 16), so a false claim
  never hides the author's. A copy of the target stored or fetched later is purged if any
  claim is its author's or an admin's. Past 100,000 tombstones the oldest go, and past 16
  claims a new one is not kept; either way the conversation's **floor** rises above the target:
  nothing below the floor is stored again, so a forgotten delete can never be undone on disk.
  Display below the floor falls back to what the app did before the cache existed: server
  pages are rendered with the delete messages they carry (and the superseders the server
  names), so a delete whose tombstone was dropped is applied only if it reaches the client
  again that way. History deletes and the purge mark are kept for a conversation even while
  nothing of it is cached (a history delete pushed then still raises the mark).
- **Refetches:** a message fetched again (a page overlapping the range) keeps what was applied:
  a deleted record stays deleted, an edited one keeps its edit's text (the server's copy is the
  original), and the known superseders are applied again.
- **Delete history** (by an admin): every record below `upto` (but deletes, the TLF-name message
  and history deletes) is purged, and the mark is kept so older pages stored later are purged
  too.
- **Retention:** the conversation's `expunge.upto` from the inbox purges like a history delete;
  an *expire after* policy purges cached messages older than its age at every sync. Purges
  cover chunks written in the same change (a first page with its own history delete).
- **Pages from the server** — every page, as part of verifying it — are purged below the
  conversation's purge mark and where a tombstone applies, before they are stored or rendered.
  Pages for scrolling either way, jumps and search are also rendered with the cached
  superseders of their messages (edits of messages older than the range), so an old copy sent
  again cannot undo a change seen before.
- **Leaving / removal / team removal / reset conversations:** a conversation that is no longer
  in the inbox (or whose membership is not active) is deleted from the cache.
- **Account:** logging out deletes the cache directory; a revoked device or a reset of our own
  account deletes it too. Locking drops the key and all decrypted state from memory.

Rewritten chunks contain only live records, so there is no dead space to compact.

## 4. Reading

- Thread pages (`thread`, `older`, `newer`, `around`) are served from the range when they lie
  in it (visiting only the chunks that exist), else from the server (and stored). A page from disk is rendered with its superseders,
  the superseders' deletes and the replies' parents, all from their records.
- **Search across the boundary:** a scan carries, from cached pages as from server pages, the deletes, history deletes
  and edits of messages older than the pages scanned so far, and applies them to the pages
  below (so a server page below the floor is filtered as a scan without the cache would).
  After every page, cached or not, what has passed its targets is dropped and wiped, so a long
  search holds only the changes still to apply.
- **Search** reads the range from disk (pages of 1,024 ids, chunks decrypted in parallel on the
  process-wide pool of 4 blocking workers shared with unboxing; each worker keeps its slot
  until it returns and stops between chunks once the search is dropped), rendered exactly as thread
  pages, then continues on the server below `lo` and stores what it fetches. Decrypted buffers
  are zeroized after use; messages kept for rendering are wiped as before. An inverted index
  was not built: a linear scan of 20,000 cached messages takes ~0.15 s (§7), and an index
  would be more plaintext-derived data on disk.
- **Search across all conversations** (`search::all`, `Client::search_targets`,
  `Client::scan_quiet`): the inbox is fetched again (one request) so each conversation's
  newest message id is current. Phase 1 reads, a few conversations at once, the cached range
  of every conversation whose range reaches that id (every change to a cached message is a
  newer message, so such a range has them all), from its top down to `lo`, as the search above
  does but without syncing first: no network for the messages (stubs that failed to verify are
  fetched again as for any page). Phase 2 goes on, three conversations at a time in the
  official priority order (recent activity and unread messages first), below `lo` through the
  server; a conversation whose cache is behind, not cached, or with the cache off is scanned
  there from its newest message (sync, cached range, server). The cursor is handed from one
  phase to the next, so no message is read twice or skipped. No scan is kept between phases
  (or across a stop): what a scan carries for older pages (the edits, deletes and history
  deletes it saw above the cursor) is handed on without text (their ids, targets and header
  hashes), and the reopened scan fetches them again before any page, cached or not, and
  renders cached pages with them as server pages (they may not be cached). Each must come
  back verified, with its body, the same targets and the same header hash (that very
  message); for any that does not (missing, failed, bodiless, different) its targets are not
  shown (a history delete's: everything below it), and a fetch
  that fails fails the conversation (tried again later). So what was deleted or edited stays
  so, also with the cache off. Its scans do not count as uses of the conversations
  (`touch`, §5), and what they fetch is stored **only into free space**, see §5.
- The preview shown before the sync leaves out what is not stored (exploding messages' ash
  lines, messages that failed to verify): the synced page shows them.

## 5. Size cap and eviction

The cap counts chunk and manifest bytes. It is 1 GiB unless the user sets another size,
from 128 MiB to 64 GiB (`VaultState.cache.cap`, saved in the vault; `kbcli cache-size <MiB>`;
`Client::set_cache_cap`, run as a cache operation, serialized with commits). After a commit
that leaves more, chunks are evicted until 90% of the cap remain. A new cap is in force at
once: a lower one evicts down to it in a commit made right away, a higher one lets the cache
grow. The cap is saved before that commit; opening the cache enforces the saved cap (a commit
that evicts) before anything uses it, so a crash in between, or files from a larger cap, still
end within the cap. Setting the cap fails if the cache is on and cannot be opened. Eviction runs in rounds: evicting a target can give its newest edit's text back to a
newer chunk (§3.2), so after those chunks are written the sizes are checked again and
eviction goes on until 90% hold. (For live tests only, the environment variable
`RUSTKEYBASE_TEST_CACHE_MIN_KIB` lowers the smallest cap allowed.)

**Search write-back.** Pages fetched by the search across all conversations (its syncs,
server pages and refetched stubs) are committed with eviction off (`Engine::prepare_with`):
when they fit under the cap they are stored like any page. Otherwise only what they change
in the cache is applied (`Ingest::sanitize_only`): edits and deletes of cached messages,
tombstones, history deletes and retention purges, and refreshed records inside the cached
range; the new history is dropped (its chunk files removed) and the cached range does not
grow. A record such a store would make larger (a longer refreshed message, a longer edit's
text) is kept as a stub fetched again when shown (an edit is stripped instead, keeping its
target, sender and header hash, §3.2), so it never grows the cache either. Sizes on disk are
compressed and padded, so a record no longer than before can still take more room: if such a
store leaves the cache larger than before and above its cap, it is made again with every
record it changes a stub (or stripped). So removed plaintext never stays cached because a page did not fit. Such a
search never evicts, so it cannot push the history of daily chats out, and never sets `full`
(it only fills free space). A cache large enough for every conversation ends up holding all
of them after one complete search; a smaller one keeps what it has, and the search fetches
the rest again next time. It does not `touch` the conversations either, so their frequency and
base (the GDSF priority below) do not change. Conversations it creates in the cache start with
no uses (base 0, so their history goes first when something else evicts) but with the current
time as their last use for the whole-conversation LRU, which only applies when the protected
tails alone exceed the cap.

**Full.** The cache is *full* when it had to evict history it would otherwise keep (a chunk
or a whole conversation evicted to stay under the cap, including after the cap was lowered),
and still holds at least 75% of the cap. The manifest records since when (`full_since`, ms;
0: not full), so it survives restarts. It is set by the first commit that evicts; it ends at
a commit that evicts nothing and leaves less than 75% of the cap in use: after the cap was
raised enough, conversations were left or deleted, or retention purged enough. Clearing the
cache (or turning it off) ends it too. Eviction leaves 90% of the cap, so a full cache that
keeps filling up stays full (with the same time) instead of flipping on and off at each
commit; using a little less (75% to 90%) does not end it either. `Client::cache_status`
reports the cap, the bytes used, `full` and `full_since`; `kbcli cache-status` prints them.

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

Search across all conversations, `cargo test -p kbcore --release search_all_speed -- --ignored
--nocapture` (`chat::tests`, the engine `search::all::run` over the cache and a simulated
server as above): 20 conversations (one of 20,000 messages, 19 of 1,000; 39,000 messages,
4.4 MB cached): **warm 0.20 s** (all from the cache), **cold 21.6 s** (cache off: 390 pages,
three conversations at once; the long conversation's 200 pages take 20 s on their own).

Live (test account, 21 conversations, 320 messages, GUI debug build): the first search
(nothing cached) 4.4 s; the same search again 0.44 s, all of it from the cache (most of it the
inbox request that starts every search).

Live (test account, 1:1 conversation of ~140 messages, a fresh `kbcli history` process):
the cached preview took 1–4 ms; the synced first page ~1.3 s both cold and warm, since a fresh
process spends it loading and verifying the team and users, which the cache does not hold.
In the GUI after a restart, the cached messages were on screen 0.25 s after the click; the
synced view (with an edit, a delete and an exploding message made meanwhile) followed.
