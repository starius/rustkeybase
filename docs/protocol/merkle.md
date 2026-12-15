# Keybase Merkle tree: roots, paths, and how loads are anchored

Source: `go/libkb/merkle_client.go` (cited as `mc:`), `merkle_checkpoint.go`, `merkle_reset_chain.go`
(`rc:`), `constants.go`, `sig_chain.go`, `teams/loader*.go`, `teams/hidden/*.go`, `chat/boxer.go`.
Line numbers refer to `/home/user/src/keybase-client/go`. Everything here was checked against live
replies (fixtures in `crates/kbcore/tests/data/merkle/`).

The Merkle tree is Keybase's commitment to the tail of every user and team sigchain. One signed
root per tree version (`seqno`) commits to: the main tree (user and team leaves), the legacy
username→uid tree, the skip table back to older roots, and some unrelated hashes (KBFS, PVL, ...).
Anchoring a load in the tree means that the server shows everyone the same chain tail and eldest
key. It cannot hide new links, roll a chain back, or fork it for one client without signing a
conflicting root, and the client's skip-pointer checks catch a conflicting root.

## 1. `merkle/root`

`GET merkle/root.json` without a session (`mc:730-777`). Arguments:
- `c=1` (server-side compression; harmless).
- `last=<seqno>`: the last root the client verified. The server then also returns `skips`, the
  skip sequence back to that root (§3).
- `skip_last=1` (only together with `last`): if the current root *is* `last`, the server returns
  just `{status, seqno}`, and the client keeps its in-memory root (`mc:760-767`). Only send it when
  the full root is still in memory.

Reply fields used: `seqno`, `payload_json` (a string), `sigs`, and `skips` (when `last` was sent).
Others (`hash`, `hash_meta`, `ctime`, `txid`, ...) are unauthenticated copies of payload fields.

`payload_json` (kept as the exact received string, because its hashes are over these bytes):
```
{"body":{"blind_merkle_root_hash":hex32, "external_urls_hash":hex64, "kbfs":{...},
         "key":{"kid":...}, "legacy_uid_root":hex32, "prev":hex64, "proof_services_hash":hex64,
         "pvl_hash":hex64, "root":hex64, "seqno":N, "skips":{"<seqno>":hex32,...},
         "txid":..., "type":"merkle_root"},
 "ctime":unix_seconds, "tag":"signature"}
```
(`MerkleRootPayloadUnpacked`, `mc:373-404`.)
- `hash_meta(root) = SHA256(payload_json)`, the root's "short hash" (`mc:365-367`, `562-564`).
  Skip pointers, chat headers (`seqno`+`hash`) and `merkle_root` link fields refer to it.
- `body.root` is the SHA-512 of the top node of the main tree (§4).

### 1.1 Signature (`verifyRootHelper`, `mc:1354-1397`)
- Rollback: if the client already verified root `cur` and `new.seqno < cur.seqno`, reject
  ("Server rolled back Merkle tree") (`mc:1359-1361`). If `hash_meta` is equal to the known root's,
  there is nothing more to check (`mc:1363-1366`).
- `sigs` is an object keyed by KID hex. Go uses the first key that is in its pinned set
  (`findValidKIDAndSig`, `mc:1217-1230`; Go map order is random, so any pinned key will do). The
  production set is `MerkleProdKIDs` (`constants.go:171-174`):
  - `010159baae6c7d43c66adf8fb7bb2b8b4cbe408c062cfc369e693ccb18f85631dbcd0a` (PGP; we don't use it)
  - `01209ec31411b9b287f62630c2486005af27548ba62a59bbc802e656b888991a20230a` (Ed25519)

  Live replies carry only the Ed25519 key's entry `sigs["0120…230a"].sig`. That value is
  base64 of a msgpack `NaclSigInfo` packet with `detached: true`, and it embeds the payload anyway.
  Verification is `NaclVerifyWithPayload(sig, payload_json)` (`kbcrypto/nacl_sig_info.go:98-131,
  178-195`): the packet's `key` must be the pinned KID; if the packet's `payload` is present, it
  must equal `payload_json` byte for byte; and for sig version 0/1,
  `ed25519.Verify(key, payload_json, sig)` (no prefix).
- Skip table shape (`verifyRootSkips`, `mc:1399-1424`): for a root at `seqno = s > 1`, the set of
  keys of `body.skips` must be exactly `{ s - 2^i : 0 <= i < ceil(log2 s) }`. Values are not
  checked here; they are checked when a skip sequence walks over them (§3).

### 1.2 Freshness and the checkpoint
- A root is reused for lookups if it was *fetched* less than `DefaultMerkleRootFreshness = 1 min`
  ago (`constants.go:801`, `mc:667-694`, used by `LookupUser` `mc:1786` and `lookupTeam`). Chat
  boxing accepts a root up to `ChatBoxerMerkleFreshness = 10 min` old (`constants.go:156`,
  `chat/boxer.go:1447-1461`). Go never compares the root's `ctime` with the local clock.
- `merkle/path` may answer status `SCMerkleUpdateRoot = 300`, meaning "your root is too old". The
  client then refetches the root (freshness 0) and retries, at most 5 times (`mc:816-837, 877-879`).
- The hard-coded production checkpoint is root `5323658`, with `hash_meta`
  `fcaedac1f83bd44afa9b536d119c7936a66c938029c29b7e93d49980029873b1` and ctime `1557254350`
  (`merkle_checkpoint.go:27-30`). Any root below it is rejected (`readRootFromAPIRes`, `mc:933-949`),
  and `LastRoot` substitutes the checkpoint for an older stored root (`mc:1064-1076`).
- Persistence: Go stores the last verified root (`storeRoot`, `mc:1092-1100`, LevelDB key
  `HEAD`) and sends its seqno as `last` on every later fetch, so every new root must link back to
  it by skip pointers.

**rustkeybase:**
- When nothing is stored yet (first run), the **checkpoint** serves as `last`, so even the first
  root must link back to it. That is stricter than Go, which accepts the first root on its
  signature alone (`mc:951-960`).
- The last verified root (`seqno`, `hash_meta`, `ctime`) is stored in the vault and only moves
  forward. Each newer root is written to the vault (through the serialized vault update) before
  it becomes the in-memory anchor or is used for anything; if that write fails the root is
  rejected. The save and the in-memory commit run together in one task under the fetch lock, so
  cancelling the caller cannot separate them; a root behind (or forking from) the stored one is
  refused and the in-memory anchor catches up with the stored one. So a restart can never fall
  back behind a root this client relied on, even when the lookup that fetched it failed or was
  cancelled. The stored root is also the floor on every return path (fresh, cached or
  unchanged root): the client first catches up with it, and refuses a different root at its
  seqno. There is exactly one Merkle client per unlocked vault, shared by user and team loads
  and chat sends.
- Roots older than 7 days by local clock are rejected (also stricter than Go). Roots are
  normally minutes old. This is only an outer bound against a frozen server: a root up to a week
  old is accepted, so it does **not** prove that the loaded keys are not revoked or rotated as of
  now. A server could withhold up to a week of revocations or rotations.

## 2. Skip sequences (anti-rollback/fork between two roots)

Reading (`readSkipSequenceFromAPIRes`, `mc:951-994`): `skips` is a list of `payload_json` strings,
newest first. The sequence is `[new root payload] ++ skips ++ [last root payload]`. When the server
sends no `skips`, `verifySkipSequence` (`mc:1232-1283`) only allows that if there is no last root,
the roots predate skip support (`FirstProdMerkleSeqnoWithSkips = 835903`, `constants.go:669-671`),
or `new == last`. Otherwise it fails ("Expected a skip sequence").

Expected intermediate seqnos (`computeLogPatternMerkleSkips(last, new)`, `mc:478-496`): let `d = new - last`,
and let `b_0 < b_1 < ... < b_k` be the powers of two set in `d`. The intermediates are
`new - b_k`, `new - b_k - b_{k-1}`, ..., `new - (b_k + ... + b_1)`. The smallest bit is dropped: the last step to `last` is `b_0`.
For example, `last=5323658, new=27934487` gives 10 intermediates, `11157271, 6962967, …, 5323659` (live).

Verification (`SkipSequence.verify`, `mc:1289-1352`), with `ss = [new, i_1..i_n, last]`:
1. `len(ss) == n_expected + 2` and every `ss[1..n]` has exactly the expected seqno.
2. For every adjacent pair `(ss[j], ss[j+1])`: `ss[j].body.skips[str(ss[j+1].seqno)]` exists and
   equals `SHA256(ss[j+1].payload_json)`. Only the bookend `last` needs no payload, just its
   `hash_meta`, so a stored `(seqno, hash_meta, ctime)` is enough to anchor the next fetch.
3. Clock sanity: if `ss[j+1].ctime > ss[j].ctime`, the backwards drift must be at most 300 s per
   step and in total.
Only the new root is signature-checked. The intermediates are bound to it by hashes.

## 3. `merkle/path`

`GET merkle/path.json` with an optional session (`mc:839-892`). Arguments:
- `c=1`, `poll=10` (the server may wait up to 10 s for a race-free state).
- `tail=<root seqno>`: the client's root. The path is computed against it.
- Users: `uid=<uid>` (or `username=`), plus `load_deleted=1` and `load_reset_chain=1`.
- Teams: `leaf_id=<team id>`.

Status `0`, `205` (`SCNotFound`), `216` (`SCDeleted`), or `300` (refresh root). If the reply's
`root.seqno` is newer than `tail`, fail (`assertRespSeqnoPrecedesCurrentRoot`, `mc:894-904`). When
the server is at `tail` it returns only `root: {seqno}`. The path is verified against the client's
root (`lookupLeafAndPath`, `mc:800-814` sets `vp.root = root`). **rustkeybase** requires
`root.seqno == tail`.

Reply: `path: [{prefix?: string, node: {hash, val: string, type, ctime}}]`, from the top node down.
For users, the reply also has `uid`, `username`, `username_cased`, `id_version`, `uid_proof_path`
(legacy users only), and `reset_chain: [string]`. For teams with a session, it may have
`last_hidden_seqno` (a decimal **string**) and `last_blind_root_hash`.

### 3.1 Path walk (`PathSteps.VerifyPath`, `mc:1705-1759`)
```
curr := root.body.root          (64 bytes)
for each step i:
    require H(step.node.val) == curr   where H = SHA512 if |curr| = 64, SHA256 if |curr| = 32
    node := JSON(step.node.val)          = {"prev_root":..., "tab":{...}, "type": 1|2}
    require len(prefix) <= len(id) and id[0..len(prefix)] == prefix
    if node.type == 1 (MerkleTreeNode): require prefix != ""; curr := hex(node.tab[prefix])
    else (2, MerkleTreeLeaf):          leaf := node.tab[id]
```
The `node.hash` field and the step `ctime` are not trusted. In Go, a path ending at an interior
node, or a leaf node without `id`, is "not found". The caller then treats the leaf as empty
(`mc:1649-1675`), so Go accepts a truncated path as proof of absence.
**rustkeybase** does not take the step `prefix` from the server: the tree branches on one hex
digit per level, so the node at level `i` covers `id[..i]`, every key of an interior node must be
`i + 1` digits starting with `id[..i]`, and the child followed is `id[..i + 1]` (the step's prefix
must equal it); a leaf node's keys must all start with `id[..i]`. Absence is accepted only at the
last step. It requires the walk to end at a type-2 node that contains `id` for current lookups
(we only look up users and teams that must exist); historical lookups (§3.4) accept absence as
Go does, since audits probe roots from before a team existed.

### 3.2 User leaf (`parseMerkleUserLeaf` `mc:1516-1555`, `parseV2` `mc:1475-1514`, `parseTriple` `mc:1426-1462`)
`[2, public_triple, private_triple, eldest_kid|null, reset_tail|null]` (live:
`[2,[13,"b1ba…","f85d…"],[],"0120…",null]`). A triple is `[]` (absent) or
`[seqno, link_id_hex32, sig_id_base_hex32?]`. Legacy v1 leaves are a bare triple, detected by
element 1 being a string. `public_triple` is the sigchain tail. `eldest_kid` is the eldest key of the
**current** subchain (`null` for a reset account with no new eldest link).
`reset_tail = [reset_seqno, sha512_hex]`.

Username binding (`verifyUsername`, `mc:1603-1647`): accept if
`uid == sha256(lowercase(username))[0..15] || 0x19`, or the same with `username_cased`. Otherwise
(legacy uid) walk `uid_proof_path` from `body.legacy_uid_root` (32-byte, SHA-256 nodes) to the
key `hex(sha256(lowercase(username)))`, whose leaf value must be the uid.

Reset chain (`rc:58-166`): each `reset_chain[i]` is a JSON string `ResetLink`
`{ctime, merkle_root:{hash_meta, seqno}, prev:{eldest_kid?, public_seqno, reset: hex64|null},
reset_seqno, type: 1 reset | 2 delete, uid}`, with `hash = SHA512(string)`. Requirements:
`len == reset_tail.seqno`, `hash(last) == reset_tail.hash`, and `reset_seqno == i+1`; each
`prev.reset` is the previous link's hash, and the first is `null`. If any delete appears, the last
link must be a delete.
**rustkeybase** additionally requires that the current subchain starts after the last reset:
`subchain_start > last.prev.public_seqno`.

### 3.3 Team leaf (`parseMerkleTeamLeaf`, `mc:1557-1601`)
`[2, public_triple, private_triple, ...]`. A private team's chain tail (seqtype 3) is
`private_triple`, and a public team's is `public_triple` (`teams/loader_ctx.go:259-273`). Live, for
team `rkbt249306`: `[2,[],[4,"d715…","11f2…"],null,null]`. The hidden chain has **no** leaf in the
main tree. `last_hidden_seqno` comes from the server outside the tree, and Go trusts it
(`teams/hidden/hidden.go:310-348`: "we trust the server on this as the blind tree is an
experimental feature").

### 3.4 Historical lookups (`lookupLeafHistorical`, `LookupLeafAtSeqno`, `LookupLeafAtHashMeta`)
Used for happens-before proofs (`teams/proofs.go`) and audits (`teams/audit.go`,
`box_audit.go`). Request: `merkle/path` with `leaf_id=<uid or team id>`, `start_seqno=<old root>`
or `start_hash_meta=<hex>`, `no_root_sigs=1`, `tail=<our current root seqno>`, `poll=10`, `c=1`.
The reply's `root.payload_json` is the **old** root (unsigned: `no_root_sigs`); it is bound to
our verified current root by the reply's `skips` (§2: `verify_skip_sequence(current, skips,
old)`), and must be the root asked for (seqno, or `hash_meta`). The path is walked from the old
root's hash; absence (an interior node without the child, or a leaf node without `id`) means the
leaf did not exist then. Roots before the checkpoint (5323658) cannot be examined
(`FirstExaminableHistoricalRoot`); a link's `merkle_root` older than that is bumped to the
checkpoint (`merkleLookupTripleInPast`). If our root is older than the one asked for, refresh it
first; status 300 also means refresh. Implemented as `Merkle::lookup_leaf_at` /
`lookup_historical`; `kbcli leaf-at <id> <root>` is a dev aid.

## 4. How Go uses the leaves

### 4.1 Users (`libkb/sig_chain.go`, `loaduser.go`)
- The leaf is fetched *before* the chain (`loadUser`, `loaduser.go:435-460`).
- When links come from the server, some non-stubbed link must sit at `leaf.public.seqno` with
  `link_id == leaf.public.link_id`; otherwise "Failed to reach" (`sig_chain.go:352-366, 389-392`;
  `chain_link.go:566-579`). Links *after* the leaf are accepted, to allow a race between the two
  calls.
- A local chain longer than the leaf is a rollback, and an equal seqno with a different id is a
  "wrong tail" (`CheckFreshness`, `sig_chain.go:1291-1356`).
- The current subchain is cropped using the **leaf's** eldest KID. If the last link's eldest
  differs, the account was reset, and the current subchain is empty (no keys)
  (`cropToRightmostSubchain`, `sig_chain.go:634-665`; `verifySigsAndComputeKeysCurrent` `:913-936`).
- `MatchUser` (`mc:2098-2109`, called at `loaduser.go:394`): the leaf's username and uid must equal
  the loaded user's.

**rustkeybase:** the leaf is looked up first. Links after the leaf triple are dropped before
replay: they are not anchored yet, and the next load picks them up. The replayed chain's tail
must be the leaf triple. The eldest KID must equal the leaf's, or the user is treated as reset
(no keys) when the leaf has none. The TOFU eldest pin and the stored chain tail are still
enforced as defence in depth.

### 4.2 Teams (`teams/loader.go`, `loader_ctx.go`)
- `merkleLookupWithHidden` (`loader_ctx.go:233-245`) gives `(seqno, link_id)` of the visible tail
  plus the hidden response (`last_hidden_seqno`).
- A link with seqno > leaf seqno is a "green link" error, and the load retries from the Merkle
  lookup (`loader.go:1187-1194`, retry `:527`).
- After replay, `chain.last_link_id == leaf.link_id`, or "wrong sigchain link ID"
  (`loader.go:845-849`). A previously cached tail must still be in the new chain (`:851-861`).
- Hidden chain freshness (`teams/hidden/loader.go`):
  - `CheckHiddenMerklePathResponseAndAddRatchets` (`:523-537`): if the stored hidden tail is
    newer than `last_hidden_seqno`, reject (rollback).
  - `checkExpectedHighSeqno` (`:133-152`): the served hidden chain must reach
    `max(last_hidden_seqno, max ratchet seqno)` ("is it withholding?").
  - If the server sent no hidden data at all (no `last_hidden_seqno`) for a non-bot full load,
    fail with `HiddenChainDataMissingError` (`loader.go:797-803`).
- Ratchets (`teams/hidden/ratchet.go`, `loader2.go:1054-1060`, `loader.go:1206`): a visible link
  may carry `body.team.ratchets: [hex32]`. Each must be unblinded by an entry of the `team/get`
  field `ratchet_blinding_keys`: base64 of msgpack
  `[{b: Tail{h: bin32 link id, s: seqno, t: 17}, r: {k: bin32 key, r: bin32 ratchet}, v: 1}]`,
  checked as `HMAC-SHA512(k, msgpack(b))[0..32] == r` (`ratchet.go:135-161, 208-234`). For every
  unblinded tail: `t == 17`; the hidden link at `s`, if loaded, must have id `h`; it must not
  clash with another ratchet for the same `s`; and it raises the "max ratchet" that the served
  hidden chain must reach (`checkRatchet` `:355-380`, `loader.go:AddUnblindedRatchet :606-632`).
  Because the visible chain is Merkle-anchored, ratchets anchor the hidden chain transitively.
  Go also stores the ratchet set and rechecks later updates against it.
  **rustkeybase** gets the same effect from the vault's stored hidden tail.
- Parent pointers of hidden links must hit the loaded visible chain
  (`CheckParentPointersOnFullLoad`); rustkeybase already does this.

### 4.3 Chat (`chat/boxer.go`)
- Sending: the client header carries `merkleRoot = {seqno, hash}`. Here `hash` is the 64-byte
  `body.root`, not the `hash_meta` (`ToInfo`, `mc:2072-2077`). It comes from a root at most
  10 min old (`boxer.go:1447-1461, 1612-1633`).
- Receiving (V2+): the server header's `merkleRoot` must equal the signed one, and must be present
  (`boxer.go:1174-1180`). Nothing else is checked.
  **rustkeybase** also requires a 64-byte hash and a positive seqno. It does not compare that
  root with the roots it has verified itself, and neither does Go. When sending, it takes
  `seqno` and `hash` from a signature-verified root, not from the reply's unauthenticated copies.

### 4.4 Recipients of key boxes (`teams/member_set.go:216-260`, `teams/teams.go:1930-2030`)
Before boxing a team key or seed to a user, Go loads the user (`loadUPAK2` with force-poll, which
is a Merkle-anchored load). It requires the user's current `EldestSeqno` to equal the
member's UV (otherwise `AccountResetError`), and boxes to their latest PUK (generation > 0).
A membership change that removes anyone rotates the PTK (`recipientBoxes`, `teams.go:1960-1972`;
`rotateBoxes` `:1992-2030`). The new seed is boxed for all remaining members except restricted
bots, plus any added in the same change. The new PTK is posted in the same `change_membership`
link (visible), or as a hidden `RotateKey` link with a ratchet in the visible link. A fresh Merkle
root is forced first (`ForceMerkleRootUpdate`, `teams.go:888`).

**rustkeybase:** creating an implicit team (F3, `impteam.rs`) boxes the first seed only for
fresh, Merkle-anchored loads of every member that pass `user::box_recipient()`. The rotation
write path is planned as follows:
1. Load the team fresh (Merkle-anchored).
2. Compute `Team::box_recipients()`: members with role ≥ Reader, plus Bot, minus RestrictedBot,
   after the change.
3. Load each recipient fresh and check them with `user::box_recipient(user, uv)`: anchored, not
   reset, eldest seqno == UV, latest PUK.
4. Generate a new seed g+1 and box it to each recipient's PUK encryption key.
5. Seal the previous seed under the new one (`prev`).
6. Sign the `change_membership` with the `per_team_key` section and its reverse sig, post it, then
   reload and verify the new generation as a reader would.

## 5. rustkeybase module map
- `merkle.rs`:
  - `Merkle`: shared state of the last verified root and fetch time.
  - `root()`: freshness 60 s; checks signature, skip table and skip sequence.
  - `lookup_user()`, `lookup_team()`: path walk and leaf parse.
  - `verify_reset_chain()`.
  - `RootPin`: stored in the vault (`VaultState.merkle`).
- `user.rs` (`load_user`): leaf first, then the chain is cropped to and matched with the leaf,
  plus the eldest and reset checks. `box_recipient()` holds the recipient checks.
- `team.rs`:
  - `load`: the visible tail must equal the leaf (with a green-link retry), and the hidden chain
    must reach `last_hidden_seqno`.
  - Ratchets are unblinded and checked against the hidden chain, and the hidden chain must reach
    the highest ratchet.
  - `Team::box_recipients()`.
