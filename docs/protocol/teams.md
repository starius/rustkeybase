# Keybase teams: loading, sigchain, keys, implicit teams (implementation spec)

Source of truth: `/home/user/src/keybase-client/go` (read-only). Paths below are relative to that
directory, written `file:line`. Everything here was extracted by reading the Go code; nothing was
run against a server. Where the Go code is silent or I am inferring, it is marked **[UNCLEAR]** or
**[INFERRED]**.

Conventions: "UV" = user version = `uid%eldest_seqno` (percent form, e.g. `abcd..%3`). "PTK" = per-team
key. "PUK" = per-user key. "gen" = PerTeamKeyGeneration (int, starts at 1). Hex = lowercase.
`msgpack` = Keybase go-codec msgpack with `WriteExt=true` (`kbcrypto/kbpackets.go:161`): `[]byte` is
encoded as msgpack **bin**, strings as str.

This doc assumes a separate spec exists for: user sigchains / UPAK (device keys, eldest seqno, PUK
chain, revocations), the Merkle tree, NaclSigInfo armor, API session auth. Their interfaces to this
doc are listed in "Dependencies on other specs" at the end of section 2.

---------------------------------------------------------------------------------------------------

## 0. Identifiers

* Team ID: 16 bytes, hex (32 chars). Last byte is a type tag (`protocol/keybase1/extras.go:37-45`):
  `0x24` private root, `0x2e` public root, `0x25` private subteam, `0x2f` public subteam.
  `IsPublic()` = suffix `2e` or `2f`; `IsSubTeam()` = `25` or `2f`.
* Root team ID is a function of the name (`extras.go:2327`): `sha256(lowercase(name))[0..15] || suffix`.
  Subteam IDs are random (not name-derived); the name is attested by the parent chain.
* Implicit team name: `"__keybase_implicit_team__" + hex(16 random bytes)` (`teams/sig.go:61`,
  `extras.go:2231`). So an implicit team's ID is `sha256(thatName)[0..15] || 0x24|0x2e`, but the name
  is random and unrelated to its members; **the members<->ID mapping is only learned from the server
  (`team/implicit`) and then checked against the loaded chain** (section 4).
* Chat TLF ID for team-backed conversations is the hex team ID verbatim
  (`protocol/chat1/extras.go:2110 TeamIDToTLFID`).
* Roles (`protocol/keybase1/teams.go:17-23`): NONE=0 READER=1 WRITER=2 ADMIN=3 OWNER=4 BOT=5
  RESTRICTEDBOT=6. Privilege order (low->high): RESTRICTEDBOT < BOT < READER < WRITER < ADMIN < OWNER
  (`IsOrAbove` in `extras.go`; the numeric values are NOT the ordering).
* TeamApplication (`teams.go:58-64`): KBFS=1 CHAT=2 SALTPACK=3 GIT_METADATA=4 SEITAN_INVITE_TOKEN=5
  STELLAR_RELAY=6 KVSTORE=7.
* SeqType (`protocol/keybase1/common.go:364`): PUBLIC=1 PRIVATE=2 SEMIPRIVATE=3 USER_PRIVATE_HIDDEN=16
  TEAM_PRIVATE_HIDDEN=17. Visible team chains use `3` (private teams) or `1` (public teams)
  (`teams/sig.go:290`).

---------------------------------------------------------------------------------------------------

## 1. Loading a team: `team/get`

HTTP: `GET /_/api/1.0/team/get.json` (libkb `NewAPIArg("team/get")` prefix + `.json`), query-string
args. Bool args are encoded `1`/`0`, ints decimal (`libkb/http.go:67-77`). Session: REQUIRED for
private teams, OPTIONAL for public (`teams/loader_ctx.go:157-166`). Response is the usual Keybase
envelope with `status:{code,name}` (code 0 = OK) merged at top level.

### 1.1 Name -> ID (untrusted)
`teams/loader.go:243`:
```
GET team/get  name=<team name>  lookup_only=1  public=<0|1>
-> { "id": "<teamid hex>", ... }
```
The returned ID is **untrusted**; it must be checked later (root team: `id == sha256(name)[:15]||tag`;
subteam: via parent chain; implicit: via members, section 4). Status code `SCTeamNotFound` -> team
does not exist.

### 1.2 Full / incremental load (what the "slow" loader sends)
`teams/loader_ctx.go:157-190`:
```
GET team/get
  id=<teamid>
  public=<0|1>                       (teamID.IsPublic())
  low=<int>                          latest seqno of visible chain we already have (0 if none)
  per_team_key_low=<int>             number of PTK seeds we hold (0 if none)  [teams/loader.go:1749]
  hidden_low=<int>                   last hidden-chain seqno we hold, fully (0 if none)
  seqnos=<csv>                       optional: specific (older) seqnos to return unstubbed
  read_subteam_id=<teamid>           optional: loading as a reader of a descendant subteam
```
Semantics (inferred from caller logic, `loader.go:1749`, `loader2.go:785-825`):
* `low` -> server returns links with `seqno > low`; the first returned link must have
  `prev == hash(last link we hold)`. A stateless first implementation sends `low=0`,
  `per_team_key_low=0`, `hidden_low=0` and gets the full chain, full prev chain and all RKMs.
* `per_team_key_low=N` -> server returns `box` for the newest generation plus `prevs` only for gens
  above N; client must already hold the seed for `earliest_received-1`, else error
  ("gap in per-team-keys", `loader2.go:818-825`).
* A repoll without any `low` mismatch is only legal if you first consult the Merkle tree (section 5).

There is also a "fast team loader" (FTL; `teams/ftl.go:688`) with `ftl=1 ftl_low ftl_seqnos
ftl_key_generations ftl_version ftl_seed_low ftl_include_applications ftl_n_newest_key_generations
ftl_hidden_low`. It returns a mostly-stubbed chain. **Recommendation: do not implement FTL in v1**;
it trades verification for speed. Use the slow form above.

### 1.3 Response shape (`rawTeam`, `teams/loader_ctx.go:59-74`)
```jsonc
{
  "status": {"code":0,"name":"OK"},
  "id": "<teamid>",
  "name": {"parts": ["<team name>"]},            // an object, not a string (live); untrusted
  "chain": [ <link>, ... ],                       // visible sigchain links, ascending seqno
  "box": { "nonce":"<b64 24B>", "sender_kid":"<hex KID>", "generation":3,
           "ctext":"<b64>", "per_user_key_seqno":5 },   // may be absent/null (public team, not member)
  "prevs": { "3":"<b64 sealed>", "2":"<b64 sealed>" },   // map gen -> sealed prev, see 3.3
  "reader_key_masks": [ {"application":2,"generation":3,"mask":"<b64 32B>",
                          "appkey_derivation_version":0}, ... ],
  "subteam_reader": false,                        // true => we are only reading chain via a descendant
  "legacy_tlf_upgrade": [ {"encrypted_keyset":"<b64 str>","team_generation":1,
                           "legacy_generation":4,"app_type":2} ],
  "hidden": [ <sig3 link {"i":..,"o":..,"s":..}>, ... ],   // hidden chain, section 2.6
  "ratchet_blinding_keys": "<b64 msgpack>"        // hidden-chain ratchets, deferrable
}
```
* Chain link (`SCChainLink`, `teams/chain_parse.go:~230`):
  `{"seqno":int,"sig":"<armored NaclSigInfo b64>","s2":"<b64 outer link, stubs only>",
  "payload_json":"<string: the exact signed inner JSON>","uid":"<signer uid>","eldest_seqno":int,
  "version":2}`.
  * Full link: `sig` and `payload_json` present.
  * Stubbed link: `payload_json` empty and `sig` empty; only `s2` = base64 of the **unsigned** msgpack
    outer link (`loader_types.go:53-70`). Stubs carry no signature, so their *type* is unauthenticated;
    see 2.2 for which stubs are acceptable.
* Live (2026-12): `seqno`, `eldest_seqno` and `version` arrive as JSON ints; `hidden` is `[]` and
  `prevs` `{}` for single-generation teams; top-level `showcase` and `legacy_tlf_upgrade: []` also
  appear. A member removal (`team.change_membership` with `none`) carried a visible `per_team_key`
  (gen 2) and `prevs: {"2": ...}`; no hidden rotation was observed for these test teams.
* `box` (`teams/box.go:12`): `Nonce` (b64, already the full 24 bytes), `sender_kid` (KID of the
  sender's NaCl DH key), `generation`, `ctext` (b64), `per_user_key_seqno` (seqno, in the recipient's
  user sigchain, of the `per_user_key` link whose key the box is sealed to).
* `prevs` keys are decimal generation numbers (JSON object keys). `reader_key_masks[].mask` is std
  base64 of 32 bytes (`MaskB64 []byte`).
* `box.generation` is the **newest generation overall, including generations that exist only on the
  hidden chain** (`loader2.go:785-806` looks the PTK up via chain-or-hidden). A client that ignores
  `hidden` will fail with "per-team-key not found for generation N" as soon as a team has hidden
  rotations. So the hidden chain is **mandatory to parse** (verification depth is optional, 2.6/5).

### 1.4 Other endpoints touched
* `team/implicit` (section 4), `team/id?tlf_id=` and `team/tlfid?team_id=` (server-trusted TLF<->team
  maps for legacy KBFS-upgraded conversations; `chat/teams.go:855-905`), `team/supports_hidden_chain`
  (feature probe, `teams/hidden/hidden.go:273`), `sig/multi` (posting, section 4.4).

---------------------------------------------------------------------------------------------------

## 2. The team sigchain

### 2.1 Link encoding ("sigchain v2" for visible chain)
A link on the wire has three parts that must be consistent:

1. **Inner payload**: JSON string `payload_json`. This is the exact byte string that was hashed;
   do **not** re-serialize.
2. **Outer link**: msgpack **array** (`libkb/chain_link_v2.go:215`, `toarray`), fields in order:
```
[ version:int(=2), seqno:int, prev:bin32|nil, curr:bin32, type:int, seqtype:int,
  ignore_if_unsupported:bool, high_skip_seqno:int|nil, high_skip_hash:bin32|nil ]
```
   Older links have only the first 5/6/7 fields (`OuterLinkV2Partial0/1/2`, `chain_link_v2.go:~190-212,
   395-425`); decode tolerantly (missing trailing fields = zero/nil). Team links: high-skip fields are
   not used (`AssertInnerOuterMatch` passes `highSkip=nil`, `loader_types.go:139+`), so treat any
   non-nil high_skip as an error.
   The first byte of the raw outer must be a msgpack array marker (0x90-0x9f, 0xdc, 0xdd)
   (`msgpack.IsEncodedMsgpackArray`), else reject.
3. **Signature** (`sig` field): base64 of a Keybase packet (msgpack map `{body, hash?, tag:514,
   version:1}`) whose body is a `NaclSigInfo` `{key:<binary KID>, payload:<outer link bytes>, sig:<64B>,
   sig_type, hash_type, detached, version?, prefix?}` (`kbcrypto/nacl_sig_info.go:13-23`,
   `kbpackets.go:174`). `payload` is the raw outer link. Ed25519 verify over `payload`
   (NaclSigInfo version 0/1) or `prefix||0x00||payload` (version 2, prefix must be whitelisted,
   `nacl_sig_info.go:98-130`). The signer KID is `NaclSigInfo.key` (binary KID `01 20 <32B> 0a`).
   Go additionally rejects non-canonical msgpack by re-encoding and comparing
   (`kbpackets.go:DecodePacketFromBytes`, FishyMsgpackError); a Rust decoder should be strict about
   the same thing (no leading junk, no trailing bytes, canonical widths) or accept only what it can
   re-encode identically. That is the NaclSigInfo spec's job.

Derived values:
* `LinkID = sha256(raw outer link bytes)` (`libkb/chain_link.go:1037`). This is what the next
  link's `prev` and the Merkle tree hold. Hex-encode for JSON/inner `prev`.
* `curr` in the outer link must equal `sha256(payload_json bytes)` (`loader_types.go:75-77`,
  `AssertInnerOuterMatch`). Note `LinkID != curr`.
* SigID (needed only if you reference sigs): `hex(sha256(full packet bytes)) + "22"` for team v2
  sigs (`extras.go:801-824`: suffix `22` for v2 non-user sigs). Rarely needed for reading.

V2 type numbers and their inner `body.type` strings (`chain_link_v2.go:45-62`,
`libkb/constants.go:419-433`):

| outer type | inner `body.type`         | min signer role (`RequiresAtLeastRole`, `:144`) | notes |
|---|---|---|---|
| 33 | `team.root`               | (first link; signer must be OWNER in the link itself) | |
| 34 | `team.new_subteam`        | ADMIN | parent-side half |
| 35 | `team.change_membership`  | ADMIN | may carry new PTK |
| 36 | `team.rotate_key`         | WRITER | |
| 37 | `team.leave`              | RESTRICTEDBOT | |
| 38 | `team.subteam_head`       | (first link of subteam) | child-side half |
| 39 | `team.rename_subteam`     | ADMIN | |
| 40 | `team.invite`             | ADMIN | |
| 41 | `team.rename_up_pointer`  | ADMIN | |
| 42 | `team.delete_root`        | -> team deleted error | |
| 43 | `team.delete_subteam`     | ADMIN | |
| 44 | `team.delete_up_pointer`  | -> team deleted error | |
| 46 | `team.settings`           | ADMIN | may carry new PTK (closing open team) |
| 47 | `team.kbfs`               | WRITER | |
| 48 | `team.bot_settings`       | ADMIN | |

(45 retired.) Unknown outer type with `ignore_if_unsupported=true`: skip applying it but still chain
it. Unknown type without the flag: fail (`chain.go:~1700 default`).

### 2.2 Per-link checks (the "player")
Run for every link in order. `prev` state is `nil` for the first link.

A. **Outer chaining** (`chain.go:839 checkOuterLink`): first link: `seqno==1` and outer `prev` empty.
   Otherwise `seqno == last+1` and `outer.prev == LinkID(previous link)` (works for stubs too).

B. **Stub policy** (`loader2.go:109 checkStubbed`, `chain_link_v2.go:163`): a stubbed link may be
   accepted only if its outer `type` is one of 34 new_subteam, 39 rename_subteam, 43 delete_subteam,
   40 invite, 46 settings, 47 kbfs, 48 bot_settings, or an unknown type; and only if you are not
   loading as admin. Otherwise **reject**. A stub changes no state (members/keys never change in a
   stub-able type except `settings` which may rotate a PTK and `invite`... see 2.4 caveat). First
   link cannot be a stub.
   **Caveat (Go behaviour)**: `settings` may be stubbed for non-admins even though it can contain
   `per_team_key`; the new generation is then discovered via the `box` + a later link or fails the
   `GetPerTeamKeyAtGeneration` lookup. **[UNCLEAR]** how Go handles a stubbed settings link that
   rotated the key; in practice the server only stubs links the reader may not see, and keys come
   back in `box`. A conservative v1: request all links unstubbed (`seqnos=` all) if a needed
   generation is missing from the chain.
   A stub's link id is only vouched for by the next signed link's `prev`: a TOFU tail must be the
   last *signed* link (trailing stubs are chained but not pinned). Unknown ignorable (unstubbed)
   links must still be signed by a current member.

C. **Inner/outer match** (`loader_types.go:139 AssertInnerOuterMatch`): parse `payload_json`
   (`SCChainLinkPayload`: `{tag, ctime, expire_in, prev, seq_type, seqno, ignore_if_unsupported,
   body:{type, version, key:{kid,uid,...}, merkle_root:{seqno,ctime,hash_meta}, team:{...}}}`).
   Require: `outer.version == body.version` (2); `outer.seqno == inner.seqno`; `outer.prev ==
   hex_decode(inner.prev)` (inner `prev` is null for seqno 1); `outer.curr == sha256(payload_json)`;
   `outer.type == v2type(body.type)`; `outer.seqtype == inner.seq_type` (Go skips the compare when
   outer seqtype is 0); `outer.ignore_if_unsupported == inner.ignore_if_unsupported`.
   Also at unpack: server record's `version` and `seqno` equal the outer's (`loader_types.go:62`);
   `inner.tag == "signature"`; `inner.body.team.id == requested team id`; team `is_public` flag ==
   `teamID.IsPublic()`; for links after the first, `is_implicit` and `is_public` equal the chain's
   (`chain.go:911-935`); public teams must be implicit (`chain.go:~938`).

D. **Signature**: verify `sig` (2.1 item 3) -> signer KID. It must equal `inner.body.key.kid`
   (`loader2.go:350-362`). Then resolve signer: load user `inner.body.key.uid`; find that KID among
   the user's device keys in any incarnation (current or past eldest). The UV of that incarnation is
   the signer UV (`loadkeycache.go:28-70`). The key must have been valid when signing; see
   "Dependencies" below. Optimisation Go uses (don't copy in v1): for `team.leave` links followed by
   an admin link it trusts `link.eldest_seqno` from the server (`loader2.go:256-275`).

E. **Authorisation** (`loader2.go:285-347`, `chain.go:addInnerLink`): the signer must hold at least
   the role in the table at the time just before this link (`UserLog` state at `seqno-1`). If the
   link has `body.team.admin = {team_id, seqno, seq_type}`, the signer is claiming implicit/explicit
   admin from a chain location. **Live: the official client sets `admin` even for an owner's own
   `change_membership` links, pointing at the same team** (`{"seq_type":3,"seqno":1,"team_id":<self>}`);
   then Go only checks `assertBecameAdminAt` (rustkeybase additionally requires the signer's current
   role). For another team (usually an ancestor): load that team's chain and check the signer
   became admin at/before that location and was not demoted in between (`loader2.go:440-480`). This
   is how parent-team admins act on subteams ("implicit admins"). For `team.root` the signer must be
   in `members.owner` of that same link (`chain.go:1126`). Implemented for subteams in §2.7.

F. **Type-specific rules** (`chain.go` `addInnerLink` switch). Field presence is Tristate-enforced
   per type (Require/Disallow/Optional) - the minimum useful subset:

   * `team.root` (`chain.go:1038`): requires `name`, `members`, `per_team_key`; optional
     `invites` (implicit only), `settings`, `box_summary_hash`. `name` must be a root name; team ID
     must equal `sha256(name)[:15]||suffix`; `name` starts with `__keybase_implicit_team__` iff
     `is_implicit`. `members.owner` non-empty; `members.none` empty; implicit teams allow only
     owner+reader (also bot/restrictedbot as later additions, see below).
   * `team.change_membership` (`:1155`): requires `members`; optional `per_team_key`, `admin`,
     `completed_invites`, `used_invites`, `box_summary_hash`. Duplicate UV within one link rejected
     (`sanityCheckMembers`, `:2064`). Only owners may add or demote owners. Implicit teams have a
     strict whitelist of change shapes (invite resolution / reset-user replacement / bot add-remove;
     `:1200-1290`) - for reading you may skip that implicit-only whitelist but then you trust the
     signer's admin power (they are all owners in an impteam).
   * `team.rotate_key` (`:1324`): requires `per_team_key`; signer must be writer+ (or implicit admin).
   * `team.leave` (`:1360`): all other sections disallowed (so no key rotation); signer role >=
     RESTRICTEDBOT; effect: signer's role := NONE.
   * `team.settings` (`:~1590`): requires `settings`; optional `per_team_key`.
   * `team.invite`: requires `invites` (additions per role + `cancel`); see invites below.
   * `team.kbfs`: `kbfs.tlf.id` adds a TLF ID; `kbfs.legacy_tlf_upgrade` records
     `{app_type, team_generation, legacy_generation, encrypted_keyset_hash}` (`chain.go:2510`).
   * Subteam ops (`new_subteam`, `subteam_head`, `rename_*`, `delete_*`): require parent/child
     cross-checks (`checkParentChildOperations`, `loader2.go:~640`); implemented, see §2.7.
   * `delete_root`/`delete_up_pointer`: team deleted -> fail the load.

### 2.7 Subteams (implemented: `crates/kbcore/src/team.rs`)
Ids end in `0x25` (private; public subteams `0x2f` are refused). Loading (Go's `loader2.go`,
`chain.go`, `proofs.go`):
- **Parent first.** The subteam's head names its parent (`subteam_head.parent {id, seqno,
  seq_type: 3}`); the parent is loaded recursively with `read_subteam_id=<subteam id>`, which a
  non-member gets as a *subteam reader* (`subteam_reader: true`: membership only, no `box`, no
  hidden links, no `ratchet_blinding_keys`). A subteam-reader answer is accepted only in such a
  recursive load. Its links are anchored by its Merkle leaf like any team's (no hidden state).
- **Head (type 38).** Requires `name`, `members`, `parent`, `per_team_key`; optional
  `admin`, `settings`, `box_summary_hash`. No role check on the signer (Go: state nil), but the
  parent must have recorded the subteam: its `SubteamLog` at `parent.seqno` names this id with
  the same last name part (`checkParentChildOperations`). Subteams have no owners
  (`sanityCheckMembers disallowOwners`), and no `none` in the head.
- **Name.** `assertSubteamName`: same root, depth + 1, the second-to-last part equals the
  parent's last part at that seqno (`NameLog`). The current name is computed from the parent's
  current name plus the subteam's latest last part (`calculateName`); renames via
  `rename_up_pointer` (type 41) must match the parent's `rename_subteam`. `new_subteam` /
  `rename_subteam` / `delete_subteam` fill the parent's `SubteamLog` (stubbed for non-admins:
  only `has_subteams` is known then). Links may carry an `entropy` field (ignored).
- **Implicit admins.** A link's `admin {team_id, seqno, seq_type}` may point into an ancestor:
  the signer must have become admin+ exactly at that seqno there (`assertBecameAdminAt`). If they
  were later demoted there, the link needs a happens-before proof: the subteam's leaf at the
  demotion link's `merkle_root` must already hold this link (tail seqno >= ours and the same link
  id at that seqno) (`merkleLookupTripleInPast`; roots before the checkpoint are bumped to it).
  `team.leave` and `team.kbfs` need an explicit role. Implicit admins get the PTK seeds (box)
  but no reader key masks: they can manage the subteam but not read its chat; their
  conversations are not listed.
- **Changes** by implicit admins sign `admin` = their promotion link in the nearest ancestor
  where they are admin (`getAdminPermission`); a rotation in a subteam is boxed for the remaining
  members *and* all implicit admins (`rotateBoxes`). Granting admin in a team with subteams stays
  refused (it needs `implicit_team_keys` boxes for every descendant), as do creating, renaming
  and deleting subteams.
- **Name -> id** for subteams: `team/get name=<a.b> lookup_only=1 public=0` (untrusted; the
  verified team must carry the computed name).

### 2.3 Membership state (what you need for "current members + roles")
`body.team.members` is `{owner|admin|writer|reader|bot|restricted_bot|none: ["uid%eldest", ...]}`
(`chain_parse.go:~70`; each array element is a UV in percent form; a bare UID means eldest 1).
Apply (`chain.go:2240 updateMembership`, `:470 inform`): for each `(role, uv)`, append a log point
`(role, link seqno, ctime)` to `UserLog[uv]`. `none` means removal. **Current role of a UV = role of
its last log point** (`UserRole`); current members = UVs whose current role != NONE.
* UV identity matters: a reset user is a new UV (`uid%newEldest`); the old UV is removed by a `none`
  entry, typically in the same link.
* Role at a historic seqno = last log point with `seqno <= S` (`chain.go:148`).
* `team.leave`: `UserLog[signer] += NONE`.
* Implicit teams allow only three `change_membership` shapes (`chain.go` LinkTypeChangeMembership):
  completing active invites (one addition per completed invite), replacing a reset user with a
  newer incarnation of the same uid (removal + addition with a larger eldest seqno), and
  adding/removing bots. Anything else is rejected.
* Invites do NOT change `members`. They matter for (a) implicit-team display names (section 4) and
  (b) tracking pending SBS members. Minimal: keep a map `inviteID -> {role, type, name, status}`;
  `invites.{owner,admin,writer,reader}: [{type,name,id,etime?,max_uses?}]` add as ACTIVE;
  `invites.cancel: [id]` -> cancelled; `completed_invites: {id: "uid%eldest"}` -> completed;
  `used_invites: [{id, uv}]` (new-style multi-use invites; need not be tracked for chat);
  any invite whose Keybase UID appears in a link's role updates becomes obsolete
  (`chain.go:2285`). `type` is `"keybase"` (name is `uid%eldest`), `"email"`, `"phone"`, or an SBS
  service (`"twitter"`, `"reddit"`, ...) with `name` = the user part.
* `bot_settings`, open-team `settings` and the `seitan` invite machinery can be parsed and ignored
  for chat (note: restricted bots get no PTK seeds, see 3.1).

### 2.4 Per-team-key state and the reverse signature
`body.team.per_team_key` (`SCPerTeamKey`, `chain_parse.go:~120`):
```json
{"generation":2,"encryption_kid":"<hex KID of NaCl DH key>","signing_kid":"<hex KID of ed25519>",
 "reverse_sig":"<armored NaclSigInfo>","seed_check":"<optional>"}
```
Verify (`chain.go:2199 checkPerTeamKey`):
1. `signing_kid` is a valid NaCl-signing KID (`01 20 <32> 0a`), `encryption_kid` a valid NaCl-DH KID
   (`01 21 <32> 0a`).
2. **Reverse sig** (`libkb/id_table.go:1883`): `reverse_sig` is an *attached* NaclSigInfo signed by
   the PTK signing key (`signing_kid`; the embedded key must equal it). Its payload is the link's
   `payload_json` with `body.team.per_team_key.reverse_sig` set to JSON `null`. Verify: extract the
   payload; parse both it and (`payload_json` with that field nulled) as JSON; they must be equal as
   JSON values (Go canonicalizes both and compares bytes; semantic JSON equality is what you want).
   Purpose: proves whoever introduced the PTK held its private signing key.
3. No clash: if a key for that generation is already known (visible or hidden) its two KIDs must be
   identical (`chain.go:391`).
State: `PerTeamKeys[gen] = {gen, seqno_of_link, sigKID, encKID}`; `MaxPerTeamKeyGeneration`;
`PerTeamKeyCTime = link ctime`.
**Go does not enforce `gen == prev_max+1` on visible links** (continuity is enforced indirectly: a
seed must exist for every generation). A Rust client should enforce, after merging visible and hidden
keys, that the generation set is exactly `{1..N}` without duplicates (stricter; harmless).
**Keys are introduced by**: `team.root` (gen 1), `change_membership` (when removing a member),
`rotate_key`, `settings`, `subteam_head` (gen 1). Where it shows up: only `per_team_key` in a visible
link, or a `RotateKey` in the hidden chain (2.6). The seed itself is never on any chain.

### 2.5 Which role may do what - summary for reading
Valid signer roles are as in the table; implicit admin via `body.team.admin`; there are no
time-bounds on roles other than link order.

### 2.6 Hidden team chain ("sig3")
What it is: since the hidden-chain feature, PTK rotations of "hidden" type are not in the visible
chain; they are posted to a second chain per team (SeqType 17, `TEAM_PRIVATE_HIDDEN`) so that
server-side access control can hide *when/why* a rotation occurred. The visible chain carries only
blinded "ratchets" pointing into it. **A rotation that happened as a hidden rotation is invisible to
a client that doesn't parse `hidden`.** The `box` for the newest generation is delivered with the
usual `team/get` (1.3). Rotation types: VISIBLE (normal link) or HIDDEN (sig3) or CLKR (client
decides by feature flag) - `protocol/keybase1/teams.go:4168`, `hidden/hidden.go:CheckFeatureGate...`.
In production only teams the server flags as supporting hidden chains get hidden rotations; a reader
cannot know in advance, so always parse `hidden`.

Wire (`sig3/prot.go`, `sig3/sig3.go`): each element of `hidden` is
`{"i": b64(msgpack inner), "o": b64(msgpack outer), "s": b64(msgpack bin[64] signature)}`;
stubs have only `o` (and neither `i` nor `s`).

**Outer link** (msgpack array, `sig3/prot.go:42`):
```
[ version:int(=3), seqno:int, prev:bin32|nil, curr:bin32 (= sha256(raw inner bytes)),
  type:int (81 = RotateKey; 0 none; 65 UserPeg unused here), chaintype:int (must be 17),
  ignore_if_unsupported:bool, encryption_parameters:nil | [kid, nonce, version] ]
```
Reject if first byte is not an array marker, `version != 3`, or `chaintype != 17`
(`sig3.go:parseOuter`). Chain-link hash for `prev` of the next link = `sha256(msgpack(outer))`; use the
raw outer bytes you received (Go re-encodes; same result if canonical).

**Inner link** (msgpack **map** with these short string keys, in this field order,
`sig3/prot.go:59-70`): `b` body, `c` ctime(int seconds), `e` entropy (bin, 16B), `i` client info
`{d,v}` (omitted if absent), `m` merkle root `{c,h,s}` (ctime, hash meta bytes, seqno), `p` parent
chain tail `{h: bin32 (LinkID of the visible-chain tail it points to), s: seqno, t: chaintype}`,
`s` signer `{e: eldest_seqno, k: binary KID, u: bin16 UID}`, `t` team `{a?: {i,s,t} admin location,
i: bin16 teamID, m: is_implicit, p: is_public}`.
For `type == 81` the body is `{k: [ptk,...]}` where each ptk is a map
`{a: appkey derivation version (1 = XOR), c: {h: bin32, v: 1} seed-check post-image,
 e: bin enc KID, g: generation, r: bin64 reverse sig | nil, s: bin signing KID, t: PTK type (0 = READER)}`.
Duplicate PTK types in one link are rejected; only READER exists.

**Verification (`sig3.go:Import`, `verify`, `verifyReverseSig`)**, per link, all of which are
cheap and offline:
1. `sha256(raw inner) == outer.curr`.
2. Outer signature: `ed25519.Verify(pub(inner.s.k), "Keybase-Sigchain-3" || 0x00 || raw_outer, sig)`
   (`kbcrypto/signature_prefix.go:13,41`). Note: signature is over the *outer* bytes only; the outer
   binds the inner via `curr`.
3. Reverse sigs, for `i = last..0`: set ptk[i].r := nil, recompute `curr' = sha256(msgpack(inner))`,
   build outer' = outer with `curr := curr'`, and verify `ptk[i].r` (saved) as an ed25519 signature
   with key `ptk[i].s` over `"Keybase-Sigchain-3"||0x00||msgpack(outer')`. (With a single READER PTK:
   one iteration.) **Implementation hint**: instead of re-encoding the inner from a model, take the
   received inner bytes and surgically replace the msgpack value at key `r` of each ptk (bin[64] or
   whatever form it has) with `0xc0` (nil); then hash those bytes. This avoids needing byte-exact
   struct re-encoding. **Resolved** (vectors from Go's `sig3.RotateKey.Sign`): go-codec writes the
   `[64]byte` sig and all `[]byte`/`[N]byte` fields as bin, and the inner map keys are already in
   sorted order, so decoding into a generic msgpack value, requiring that it re-encodes to the exact
   received bytes, setting `r` to nil and re-encoding works.
4. Sequence: `seqno` strictly +1, `prev` of link n = hash(outer of link n-1); first link of the chain
   (seqno 1) has `prev == nil`; at the start of an incremental update the first link's `prev` must
   equal the stored hash of the preceding link (`loader.go:checkPrev`, `sig3.go:CheckLinkSequence`).
5. Hidden `RotateKey` generation vs visible chain: a generation may not appear in both
   (`CheckPTKsForDuplicates`, `checkPTKGenerationNotOnHiddenChain`, `loader2.go:1062`).

**What the client does with the result** (`hidden.go:populateLink`, `chain.go:356-433`):
`ReaderPerTeamKeys[gen] = hidden seqno`; `HiddenPerTeamKey{gen, hiddenSeqno, sigKID=ptk.s, encKID=
ptk.e}` is merged into the same key table as visible PTKs. `GetPerTeamKeyAtGeneration` first checks
visible then hidden. Latest generation = max over both.

**Seed check** (ties hidden PTKs to seeds you already know; `loader.go:CheckUpdatesAgainstSeeds`,
`keys.go:423 computeSeedCheck`): for every hidden link's READER ptk at generation g, the client
computes `check(g)` from its decrypted seeds and requires `sha256(check(g)) == ptk.c.h`. Definition:
```
check(0) = "Keybase-Derived-Team-Seedcheck-1" || 0x00 || teamID_bytes(16)     (a byte string)
check(g) = HMAC-SHA512(key = seed_g, msg = check(g-1))[0..32]                    (for g >= 1)
post_image(g) = SHA256(check(g))
```
(`check(g)` depends on all earlier seeds, visible and hidden alike.) Skipped for RESTRICTEDBOT
(they have no seeds).

**Ratchets / blind tree** (`hidden/ratchet.go`, `loader.go:Check...`): a visible link may carry
`body.team.ratchets: ["<hex 32B>"]`, each `HMAC-SHA512(key=blindingKey, msg=msgpack(sig3.Tail))[0..32]`
where `Tail={h,s,t}` points at a hidden-chain link; blinding keys come in `ratchet_blinding_keys`
(`b64(msgpack([ {b: Tail, r: {k: key, r: hash}, v: 1}, ... ]))`). The client checks that no hidden
link it later sees contradicts a ratchet, and that the server returns at least up to the ratcheted seqno
(anti-withholding). Also `last_hidden_seqno` from the Merkle path (the blind tree) is used. **Deferrable
in v1** with consequences in section 5.

**Signer authentication of hidden links**: the Go loader verifies the outer signature with the KID
*named inside the inner link* but does not (in the code I read) verify that this KID belongs to a team
member's device; it only uses the signer later to decide whether to rotate (`checkNeedRotate`,
`loader.go:1116`). Security therefore rests on: (a) the box seed is validly derived into the
advertised PTK KIDs (3.5), (b) the seed-check chain from older seeds, (c) the reverse sig. See open
questions.

### Dependencies on other specs (what this section needs from user-sigchain code)
1. `loadKeyV2(uid, kid) -> (UV, device key record incl. revocation info, user linkmap)`.
2. Ability to say "key K of user U was valid (not revoked) at the time of this team link" -- Go uses
   happens-before proofs between the team link and the revocation link using Merkle root seqnos
   (`loader2.go:203-217`, `proofs.go`). Deferrable (5).
3. PUK private keys by user-sigchain seqno (3.2).
4. UID -> username (for implicit names).

---------------------------------------------------------------------------------------------------

## 3. Per-team-key secrets and application keys

### 3.1 Who gets what
`box` is present iff the server will give this user the PTK seed: explicit members READER and above
(and BOT; not RESTRICTEDBOT), and in some cases implicit admins loading a subteam. `reader_key_masks`
are only returned/used for explicit members of role >= BOT; for anyone else Go discards masks
(`loader2.go:827-870`). RESTRICTEDBOTs get neither (`loader.go:~930`): don't call the secrets path
for them. For public teams there may be no box (`loader.go:~925`); chat on public impteams uses a
fixed all-zero key (3.6).

### 3.2 Opening the box
`TeamBox.Open` (`teams/box.go:21`) calls `NaclDHKeyPair.Decrypt` (`libkb/naclwrap.go:710`):
```
ctext  = b64dec(box.ctext)                               // 32 + 16 bytes
nonce  = b64dec(box.nonce)                               // must be exactly 24 bytes
sender = NaCl DH public key parsed from KID box.sender_kid (bytes [2..34] of 01 21 <32> 0a)
recipient secret = DH secret key of *our* PUK at user-sigchain seqno box.per_user_key_seqno
seed   = crypto_box_open(ctext, nonce, sender_pub, recipient_secret)   // curve25519xsalsa20poly1305
         plaintext must be exactly 32 bytes
```
The "recipient" check in Go also requires that the box receiver KID equal our PUK KID; irrelevant when
you derive the key yourself.
* Our PUK DH key at generation g: `puk_seed_g -> HMAC-SHA256(key = puk_seed, msg =
  "Derived-User-NaCl-DH-1") = 32-byte DH secret` (`libkb/per_user_key.go:34`, `naclwrap.go:673`,
  `constants.go:646-647`). NOTE: the **user** derivations use HMAC-**SHA256** with key=seed; the
  **team** ones below use HMAC-**SHA512** truncated to 32. Don't mix them up.
* `per_user_key_seqno` is a *user sigchain seqno* of the `per_user_key` link, not a generation
  number; map seqno -> generation via the user's PUK chain (UPAK `perUserKeys`). Older PUK seeds
  are obtained through the PUK `prev` secretbox chain.
* The sender (`sender_kid`) is a device DH key (create path uses the active device encryption key,
  `create.go:157-176`). **Go does not check that the sender is a team member's device** (TODO at
  `loader2.go:897`); trust comes from 3.5.

### 3.3 `prevs`: older generations
The box is for generation `box.generation = G` only. `prevs[g]` (JSON key = generation `g`, decimal)
is the seed of generation `g-1` encrypted so that the holder of seed `g` can open it
(`teams/loader2.go:907-956`, `keys.go:398 decryptPrevSingle`, `keys.go:345-373`):
```
raw    = b64dec(prevs[g])
decode = msgpack array [version:int (must be 1), nonce:bin24, ciphertext:bin]
key    = HMAC-SHA512(key = seed_g, msg = "Keybase-Derived-Team-NaCl-SecretBox-1")[0..32]
seed_{g-1} = secretbox_open(ciphertext, nonce, key)          // xsalsa20poly1305, plaintext 32 bytes
```
Algorithm: `secrets=[seed_G]`; `for g = G-1 downto 1: p = prevs[g+1]; if absent: break; seed_g =
decrypt(p, seeds[g+1])`. (i.e. `prevs` is indexed by the generation whose seed *opens* it.) Resulting
seeds cover `[earliest..G]`. If `earliest > 1` the client must already hold `seed_{earliest-1}` else
error. Zero seeds are rejected.

### 3.4 Derivations from a PTK seed (all byte-exact)
```
derive(seed, ctx) = HMAC-SHA512(key = seed[32], msg = ASCII(ctx))[0..32]        // teams/keys.go:386
```
| purpose | ctx string (`libkb/constants.go:710-720`) |
|---|---|
| team signing key (ed25519 seed) | `Keybase-Derived-Team-NaCl-EdDSA-1` |
| team encryption key (curve25519 secret) | `Keybase-Derived-Team-NaCl-DH-1` |
| prev secretbox key | `Keybase-Derived-Team-NaCl-SecretBox-1` |
| app KBFS | `Keybase-Derived-Team-NaCl-KBFS-1` |
| app CHAT | `Keybase-Derived-Team-NaCl-Chat-1` |
| app SALTPACK | `Keybase-Derived-Team-NaCl-Saltpack-1` |
| app GIT_METADATA | `Keybase-Derived-Team-NaCl-GitMetadata-1` |
| app SEITAN_INVITE_TOKEN | `Keybase-Derived-Team-NaCl-SeitanInviteToken-1` |
| app STELLAR_RELAY | `Keybase-Derived-Team-NaCl-StellarRelay-1` |
| app KVSTORE | `Keybase-Derived-Team-NaCl-KVStore-1` |
| seed check base | `Keybase-Derived-Team-Seedcheck-1` (used as prefix, 2.6) |

* Signing key pair: `ed25519` keypair whose 32-byte **seed** is `derive(seed, EdDSA ctx)`
  (`keys.go:129`, `naclwrap.go:397-440`; Go's `ed25519.GenerateKey(reader)` reads exactly 32 bytes as
  the seed). Public KID = `01 20 <32B pub> 0a`.
* Encryption key pair: Curve25519 with the 32 bytes as the **private scalar** (as given; scalar-mult
  clamps internally; `box.GenerateKey` reads 32 bytes as private, public = scalarmult-base)
  (`keys.go:149`, `naclwrap.go:446-480`). KID = `01 21 <32B pub> 0a`.
* Test vector (seed = bytes 0x01..0x20): EdDSA ctx -> `8eace03da9a1385b1f908f703bd90f1102c360b7f01bc1022269c06152a33cc2`;
  DH -> `002cf4a6586df92443a9fafc8d348ce052003aaa85509a310aca7c976a9113e0`;
  Chat -> `fb328dd5e18265168e2621128182be229b60fd461a479410f7d40b11575596cd`;
  KBFS -> `56a2237844315f6edf6b59593707728bed5d606f431978f0a8d54ed4e798879d`;
  SecretBox -> `7ef55fd9cea702a13aa9229d2e5e031cc55b2d373db5375c7d4e0e733cc9643e`
  (computed independently with Python hmac/sha512; NOT produced by the Go code).

### 3.5 Verifying a seed against the chain (do this before using any key)
`GetAndVerifyPerTeamKey` (`keys.go:20`): derive the signing and encryption public KIDs from the seed
and require `signingKID == chain.PerTeamKeys[gen].SigKID` AND `encKID == chain.PerTeamKeys[gen].EncKID`
(visible or hidden chain entry). This is the central authenticity check for the seed (the sender of the
box is not otherwise authenticated). Perform for each generation you use (cheap).

### 3.6 Application keys and reader key masks (RKM)
Application key for `(app, gen)` (`teams/appkeys.go:58-186`):
```
secret  = derive(seed_gen, appCtx[app])                       // 32 bytes, table 3.4
mask    = RKM[app][gen]  (32 bytes)                           // from reader_key_masks
appKey  = secret XOR mask                                     // bytewise; both must be 32 bytes
```
For `app == SEITAN_INVITE_TOKEN` there is no mask (`UseRKMForApp`, `appkeys.go:113`): mask = 32 zero
bytes (i.e. appKey = secret). For all others a missing mask is an error
(`MissingReaderKeyMaskError`). `appKey` is the 32-byte NaCl secretbox key used by that application;
chat consumes `ChatKeyAtGeneration(gen)` = app CHAT at gen, as a `CryptKey{generation, key}`
(`chat/teams.go:63-67`).

**What RKMs are.** They are per-(application, generation) 32-byte values stored by the *server*
and returned only to explicit team members of role BOT or higher (`loader2.go:831-870`). They are never
posted by the client (no client code creates one: grep found only consumers). Effect: a party that
has a PTK seed but is not an explicit member cannot derive application keys. The in-code evidence
for the purpose: FTL treats a missing RKM in a subteam as "not an explicit member of the subteam"
(`ftl.go:363-366`), and SEITAN tokens skip RKMs "because implicit admins have all the privileges of
explicit members" (`appkeys.go:113-118`). **[INFERRED]** design intent: implicit admins of a subteam
get the seeds (so they can manage/rotate) but not the masks, so they cannot read the subteam's chat.
RKMs are plain, unencrypted and unauthenticated server data (no
verification possible beyond length 32). Consequence: a malicious server can supply a wrong mask, which
yields a wrong application key (decryption failures / denial of service, or the sender and you
disagreeing on the key); it cannot learn the key without the seed. Treat a missing or wrong mask as a hard error, never fall back to a zero mask.

**Coverage rule** (`loader2.go:831-860,875-894`): after adding RKMs, for every generation `g` in
{each gen returned in any RKM, that gen-1 if >1, and the latest chain generation} and every
application in the map **except STELLAR_RELAY and KVSTORE**, a mask must be present. For v1 chat you
may relax this to "(CHAT, g) present for every g you need".

**Legacy KBFS (conversation members type IMPTEAMUPGRADE / `kbfsEncrypted`)**: chat messages for old
TLF-upgraded conversations are encrypted with KBFS "CryptKeys" delivered via `legacy_tlf_upgrade`
(`loader2.go:~730`). Per entry: `key = appKey(app_type, team_generation)`; require `sha256(encrypted_keyset
string bytes) == chain legacy_tlf_upgrade.encrypted_keyset_hash` (hex of the `team.kbfs` link field);
`packed = b64dec(encrypted_keyset)`; msgpack `{v, e: bin, n: bin24}`; `plain = secretbox_open(e, n, key)`;
`plain` = msgpack array of `{KeyGeneration:int, Key:bin32}`; last entry's `KeyGeneration` must equal
chain `legacy_generation`. KBFS-key generations are exposed to chat as the legacy generation numbers;
new team keys are numbered `legacyLatest + teamGen` for "WithKBFS" lookups (`appkeys.go:35-47,
82-100`). **Later phase**; flagged **[UNCLEAR]** on `Bytes32` msgpack form.

**Public teams (public implicit teams / public chat)**: chat uses a constant all-zero 32-byte key,
generation 1 (`chat/boxer.go:46-55`, `chat/teams.go:24-26`). No team key is involved.

### 3.7 "Current user" flow (what chat needs)
1. Load team (1.2) -> verified chain -> `latestGen = max(visible,hidden)`.
2. Open box (3.2), walk prevs (3.3), verify seeds vs chain (3.5).
3. For `(CHAT, gen)`: derive `secret`, XOR RKM -> `appKey`.
4. Encryption of new messages uses `latestGen`; decryption of message with generation `g` uses
   `appKey(CHAT, g)` (chat message header carries the generation).

---------------------------------------------------------------------------------------------------

## 4. Implicit teams

### 4.1 Display name grammar and normalization
Examples: `alice,bob`, `alice,bob#carol`, `alice,bob@twitter,+...`, with optional suffix
` (conflicted copy 2017-03-04 #1)`. (`libkb/assertion.go:810-860`, `kbfs/tlf/utils.go:74-105`,
`teams/resolve.go:75`, `teams/implicit.go:333`):
1. Lowercase the whole string. Split on the first space: `assertions` and optional conflict suffix
   matching `^\(conflicted copy (\d{4}-\d{2}-\d{2})( #(\d+))?\)$` (generation default 1).
2. Split `assertions` on `#`: at most 2 parts -> `writers`, optional `readers`. Writers non-empty.
3. Each part is a comma-separated list of users; each user is a Keybase username or a social
   assertion (`name@service`, `+` composes compound assertions which implicit teams cannot hold unless
   they resolve).
4. Resolve every user. Resolved Keybase users -> usernames; unresolved single social assertions stay
   as `SocialAssertion{user, service}`. Dedupe across writers then readers with one shared "seen" set
   (`alice#alice` -> `alice`; `deduplicateImplicitTeamDisplayName`, `resolve.go:~215`), so a user in
   both lists stays a writer.
5. Format: normalize each name (usernames lowercase; assertions to `user@service`), sort each set
   lexicographically (byte order), join with `,`; if readers non-empty append `#` + readers; if a
   conflict suffix exists append `" (conflicted copy YYYY-MM-DD #N)"`. (Chat may order the own name
   first via `FormatImplicitTeamDisplayNameWithUserFront`; that is a display variant, not canonical.)
6. Writers ARE the team's `owner` role, readers the `reader` role. A name for creation must be fully
   lowercase, else rejected (`implicit.go:assertIsDisplayNameNormalized`).
Public vs private is a separate bool, not part of the string (private teams ID suffix 0x24, public
0x2e).
Identify step: after resolving, Go runs `identify2` for each resolved non-KB assertion and
(in chat) identifies all members; and "peg" checks (reset detection). Deferrable but see section 5.

### 4.2 Lookup (read path)
`team/implicit` (`teams/implicit.go:96`):
```
GET team/implicit   display_name=<formatted name WITHOUT conflict suffix>  public=<0|1>
 -> { "team_id":"<hex>", "display_name":"...", "is_private":bool,
      "conflicts":[{"team_id":"...","generation":1,"conflict_date":"2017-03-04"}] }
```
Session OPTIONAL. Errors: `SCTeamReadError` -> team doesn't exist;
`SCTeamProvisionalCanKey/CannotKey` -> "provisional" (some assertion not yet resolvable).
If the requested name has a conflict suffix, pick the conflict whose `(date, generation)` formats equal
the suffix; its `team_id` replaces the default `team_id`; none matching -> "does not exist"
(`implicit.go:attemptLoadImpteamAndConflict`). The returned IDs are **untrusted**.
Then load the team by ID (section 1.2), **force a Merkle repoll** (`ForceRepoll=true`) unless on a hot
path, and verify:
* Display name check (`implicit.go:181-250`): from the loaded chain compute the name
  (`teams/teams.go:422`): `writers` = Keybase usernames of every current `owner` UV (UID -> username
  via verified user data) + keybase-type active invites with role owner (if username not already
  seen); `readers` likewise from `reader`; plus active SBS/email/phone invites as unresolved
  assertions (owner invite -> writers, reader invite -> readers; other roles are an error).
  Format it (4.1) and require **exact string equality** with the (post-resolution) requested name
  *including conflict suffix as requested*. This is "how we make sure the server returned a team
  with the right members".
* `team.IsPublic() == requested public` and `team ID is root team` (implicit teams never subteams).
* **Conflicted copies** (implemented): `ParseImplicitTeamDisplayName` splits a name at its first
  space; the suffix must be `(conflicted copy YYYY-MM-DD[ #N])` (generation 1 by default, > 0).
  A loaded implicit team's own conflict info comes from `GET team/conflict_info tid=<id>
  display_name=<name without suffix> public=<0|1>` -> `conflict_info {generation, time (ms)}`
  (`generation` 0: not a conflict); Go caches it when final (a conflict, or no pending invites)
  and shows `<name> (conflicted copy <UTC date of time> #<generation>)`. The members are
  verified as for any implicit team, and a lookup by name also requires the loaded team's
  conflict info to equal the requested suffix (none for a plain name), as Go compares the full
  display name. A failed conflict lookup is an error, never "no conflict". Chat keeps using
  `ImplicitTeamDisplayNameNoConflicts` for TLF names. Conflicted copies are never created.
Then chat TLF ID = team ID hex (except IMPTEAMUPGRADE which uses an old KBFS TLF id from the chain's
`kbfs.tlf.id`, first one; `chat/teams.go:632-670`).

### 4.3 What a 1:1 / group chat needs in practice
`"alice,bob"` private: writers {alice,bob}, no readers. Lookup -> load -> check name -> keys (3.7).
`"alice,bob#carol"`: carol is READER. In an implicit team, chat posting rights follow from the chat
layer, not from team roles (owners write; readers read).

### 4.4 Creation when it does not exist (implemented: `crates/kbcore/src/impteam.rs`)
`team/implicit` says "does not exist" -> create (`teams/implicit.go:LookupOrCreateImplicitTeam`,
`teams/create.go:15-148,150-290`). Only if the requested name carried no conflict suffix; on
`SCTeamImplicitDuplicate` (409-like race) look up again.

Steps:
1. Name: `teamName = "__keybase_implicit_team__" + hex(rand16)`; `teamID = sha256(teamName)[:15] ||
   0x24 (private) | 0x2e (public)`.
2. Fetch a recent Merkle root (freshness `TeamMerkleFreshnessForAdmin`); ensure we have a PUK.
3. For every Keybase user in writers/readers: load current UPAK; take latest PUK. If the user has a
   PUK: add UV to `members.owner` (writer) or `members.reader` and make them a box recipient. If no
   PUK: no member; instead an invite `{type:"keybase", name:"uid%eldest", id: <invite id>}` under
   `invites.owner`/`invites.reader`. For each unresolved assertion: invite `{type:<service or
   "email"/"phone">, name:<user part>, id}` in the matching role. Invite ID: 16 random bytes + a tag suffix byte
   (`libkb.RandBytesWithSuffix(16, InviteIDTag=0x27)`, `teams/sig.go:236`, `libkb/constants.go:728`), hex-encoded (32 chars).
4. Generate PTK seed (32 random bytes), gen 1; derive signing/encryption keys (3.4); box the seed to
   each recipient's latest PUK DH public key: `crypto_box(seed, nonce, recipientPUKpub, senderDeviceDHsecret)`
   with `nonce = prefix20 || BE32(counter)`, counter starting at 1 for recipients (counter 0 is reserved
   for the "prev" secretbox), one shared random 20-byte prefix; each box is serialized as msgpack array
   `[1, per_user_key_seqno, nonce_counter, ctext]` and base64'd, keyed by UID (`keys.go:232-296`,
   `libkb/constants.go:707`). Also a **box public summary**: msgpack canonical map `{uid: puk_seqno}`;
   `box_summary_hash = hex(sha256(thatBytes))` goes into the link (`box_public_summary.go`,
   `teams.go:599`).
5. Link JSON (`teams/sig.go:28`, `create.go:440`): `ProofMetadata` outer JSON `{tag:"signature",
   ctime, expire_in:<SigExpireIn = 16 years in seconds, libkb/constants.go:215>, seqno:1, prev:null, body:{version:2, type:"team.root",
   key:{kid:<device sig KID>, uid, eldest_kid?,...}, merkle_root:{seqno,ctime,hash,hash_meta},
   team:{id,name,is_implicit:true,is_public,per_team_key:{generation:1,encryption_kid,signing_kid,
   reverse_sig:null},members:{owner:[...],admin:[],writer:[],reader:[...],bot:[],restricted_bot:[]},
   invites:{owner?:[...],reader?:[...]},box_summary_hash}}, client:{...}, seq_type:3 (or 1 if public)}`.
6. Reverse sig: sign that JSON (with `reverse_sig` null) with the **PTK signing key** as an attached
   NaclSigInfo (v0 `SignToString`), put the string into `per_team_key.reverse_sig`, re-serialize.
7. Outer: msgpack `[2, 1, nil, sha256(innerJSONbytes), 33, seqtype, false]` (7-element form, no
   high-skip) signed by the device signing key (NaclSigInfo, attached payload).
8. `POST sig/multi` JSON `{"sigs":[{"sig":"<armored v2 sig>","signing_kid":"<device sig kid>",
   "type":"team.root","seq_type":3,"sig_inner":"<inner json string>","team_id":"<id>",
   "public_keys":{"encryption":"<ptk enc kid>","signing":"<ptk sig kid>"},"version":2}],
   "per_team_key": {"generation":1,"encrypting_kid":"<device DH kid>","nonce":"<b64 prefix20>",
   "prev":null,"boxes":{"<uid>":"<b64 box>",...},"public_summary":"<b64 summary table>"}}` (`create.go:245-285`,
   `keys.go:PerTeamSharedSecretBoxes`, `kbsig.go:992`). Resolved (live, 2026-12): `per_team_key.nonce`
   is the base64 of the 20-byte prefix (`PrefixEncoded`), and `public_summary` is the **base64 of
   the encoded table** (`boxPublicSummary.EncodeToString()`), while the link's `box_summary_hash` is
   the hex SHA-256 of that table. Teams created this way pass the official client's `keybase audit
   box --attempt` (`OK_VERIFIED`). The inner JSON is Go's `json.Marshal` of a map: keys sorted,
   compact; with no invites Go still sends `"invites":{}`.
9. After posting, reload with `AuditMode_JUST_CREATED` (box audit; deferrable). The new team
   reaches the Merkle tree a few seconds later, so the first loads may fail with "not in the
   Merkle tree"; rustkeybase retries them.

rustkeybase differences: a user without a PUK is refused instead of being added as a keybase-type
invite, and social assertions are refused (no SBS invites). Every recipient is loaded fresh
(Merkle-anchored, TOFU pins checked) and checked with `user::box_recipient()` before the seed is
boxed for them (`docs/protocol/merkle.md` §4.4).

Later membership fixes for impteams (invite resolution when a SBS user proves identity, reset-user
replacement) are `change_membership` links signed by existing owners with key rotation + boxes; not
needed to read or to create fresh teams.

### 4.5 Named teams: creating and changing them (implemented: `crates/kbcore/src/teamops.rs`)

Ground truth: `teams/create.go`, `teams/teamsfuncs.go` (`ChangeMembership*`), `teams/transactions.go`,
`teams/rotate.go`, `teams/leave.go`, `teams/ratchet.go`, `teams/showcase_helper.go`. Live-tested
against the official CLI (team show/list-members, chat read, `audit box --attempt` = OK_VERIFIED).

- Every link is a sig v2 (2.2): inner JSON with sorted keys, outer
  `[2, seqno, prev, sha256(inner), type, seq_type=3, false]` signed by the device key. Links that
  carry a new PTK also get a reverse sig by the PTK signing key over the inner JSON with
  `per_team_key.reverse_sig: null`. `sig/multi` items: `version` 2 for the root, 0 for changes
  (Go's `sigVersion`); `public_keys` only for links with a `per_team_key`.
- **Root (type 33)** of a named team: name 2–16 chars `^([a-zA-Z0-9][a-zA-Z0-9_]?)+$`, lowercased;
  id = `sha256(name)[:15] || 0x24`. `members` lists all four role arrays (empty ones too) with
  `owner: ["<uid>%<eldest_seqno>"]`; no `is_implicit`/`invites`. Generation 1 seed boxed to our PUK.
  Afterwards Go creates `#general` (METADATA first message) and posts the CREATETEAM system message.
- **change_membership (type 35)**: section `{id, admin: {team_id, seqno, seq_type: 3}, members:
  {role: [uv…], none: [uv…]}, per_team_key?, box_summary_hash?, ratchets?}`. `admin` names the
  last link that gave us our admin/owner role. Empty role arrays are omitted.
  - Additions only: the *current* seed is boxed for the new members only (summary over them).
  - Removals (role `none`): **visible rotation** in the same link (Go's `rotateBoxes`): a new
    generation, prev seed sealed under the new one, boxed for every remaining member (except
    restricted bots) plus additions. Each recipient's PUK comes from a fresh, Merkle-anchored user
    load and must belong to the member's current incarnation (reset users refused).
  - Role changes only: no boxes.
  - Removals and demotions of admins/owners need a downgrade lease (`POST downgrade/team`
    `team_id, member_uids` → `downgrade_lease_id, merkle_seqno`); the link is signed against a
    Merkle root at least that new, sent with `downgrade_lease_id`, and the lease is cancelled
    (`downgrade/cancel`) if posting fails.
  - Refused locally: non-admins changing members, admins touching owners, removing the last
    owner, anything involving bots or restricted bots (restricted bots hold no key box),
    implicit teams, and new admins/owners in a team with subteams (they would need
    `implicitAdminBoxes` for the descendants; detected from `team.new_subteam` outer types).
  - Recipients are loaded fresh before the lease and again right before boxing; if any changed
    in between, the change stops (try again).
  - Post-change barrier: our link (seqno, link id) is recorded in the vault as pending *before*
    the POST. Only a definitive server rejection (a Keybase status error) clears it; after a
    transport failure, cancellation or success it stays until a Merkle-anchored load reaches
    that seqno (resolved: our link, or another link that won the seqno). While it is pending,
    no send whose team snapshot lacks it is made, and no snapshot older than the team's pinned
    tail is used. Sends hold a per-team lock shared while boxing and posting; membership
    changes hold it exclusively while recording and posting, so no send straddles a rotation.
    A load clears it only when the link at that seqno is exactly ours; if another link holds
    it, our change did not apply: it is reported as a failure and sends stay paused until the
    user redoes the change or dismisses it (`team-dismiss`, or Dismiss in the team panel).
    The pending entry keeps the exact `sig/multi` body; the next change (or redo) first re-sends
    it if the chain still ends just before its seqno (same signed link, applied at most once;
    whatever the answer, only the chain resolves it). A rejection of the *original* post (per
    `ApiStatus::is_rejection`) forgets it; HTTP 5xx and transport errors keep it. Dismiss works
    only for a change the chain proves failed (another link at its seqno).
    If the re-send is refused and the chain has not moved, "Retry change" (`team-retry`)
    rebuilds the recorded intent at the same seqno/prev with fresh recipients, boxes and lease;
    it is recorded as another attempt (a refusal drops only it, keeping the original barrier),
    and either attempt appearing on the anchored chain resolves the change.
    Otherwise a new change is refused while an earlier one is unresolved; the team's write lock is taken
    before the team is loaded and checked.
- **leave (type 37)**: section `{id, ratchets?}`, payload `permanent: false`. An admin/owner first
  steps down to writer (Go's `Leave` does). The server then queues a key rotation for the remaining
  admins (CLKR), which the official clients perform, and so do we (below).
- **rotate_key (type 36)** (Go's `Team.rotate`, `RotationType_VISIBLE`): section `{id,
  is_implicit?, admin?, per_team_key, box_summary_hash, ratchets?}` (no `members`); a new
  generation, prev seed sealed under it, boxed for every current member except restricted bots
  plus a subteam's implicit admins (`rotateBoxes`), from fresh loads. Writers and up; admins add
  their `admin` location. Members or ancestor admins whose fresh, Merkle-anchored load shows
  the boxed incarnation reset are left out (Go skips `AccountResetError`); any other recipient
  that can't be verified fails the rotation. A failed self refresh (e.g. our device revoked)
  stops it. Recorded as a pending link like membership changes; one whose boxes went stale is
  rebuilt at the same seqno by the next rotation (retry by team id, also for implicit teams).
- **CLKR** (`service/team_handler.go rotateTeam`, `teams/handler.go HandleRotateRequest`): gregor
  items of category `team.clkr`, body JSON `{team_id, generation, score, reset_users}`
  (untrusted). Load the team fresh; if its generation is still <= `generation`, rotate; then
  dismiss the item (`gregor.1.incoming.consumeMessage` with a `stateUpdate.dismissal`). Pending
  items come from `gregor.1.incoming.stateByCategoryPrefix {uid, deviceid, timeOrOffset,
  categoryPrefix}` at every connect, new ones as `broadcastMessage` pushes. Go makes a hidden
  rotation where the hidden chain is supported; rustkeybase always rotates visibly. Not done:
  the open-team reset-user sweep that may accompany a CLKR.
- **Ratchets**: when the team has a hidden chain, each new visible link carries
  `ratchets: [hex(HMAC-SHA512(k, msgpack{h,s,t:17})[:32])]` and the payload
  `ratchet_blinding_keys` = b64(msgpack[`{b:{h,s,t}, r:{k,r}, v:1}`]) for the newest hidden link.
- **Description** ("showcase"): read `team/get id=… showcase_only=1` → `showcase.description`;
  written by `POST team/team_showcase tid, description` (or `clear_description=1`). Server data,
  not signed.

---------------------------------------------------------------------------------------------------

## 5. What a minimal-but-sound v1 must verify vs. defer

### 5.1 MUST (v1)
| check | why |
|---|---|
| TLS to the Keybase API | baseline |
| Outer link decode, chain continuity (`seqno`, `prev` = sha256(outer)), inner/outer match (2.2 C) | otherwise the server can splice/reorder/alter links |
| Outer signature verifies, signer KID == `body.key.kid` | binds link to a key |
| Signer KID is a (sibkey) device key of `body.key.uid` per the user's own verified sigchain, with UV from that incarnation | otherwise the server can invent signers |
| Signer role authorisation (2.2 E) at `seqno-1` | else any user could add members/rotate keys |
| Root link: team ID derived from name, signer is owner | root of trust of the chain |
| Membership log replay (2.3) incl. UV identity | answers "who is in the team now" |
| PTK table with reverse-sig check (2.4) | authenticity of PTK public keys |
| Stub policy (2.2 B) | stubs are unauthenticated |
| Parse `hidden`, verify its sigs + reverse sigs + chaining + seed-check, merge PTKs (2.6) | otherwise newest key gen unknown/forgeable |
| Seed-vs-chain KID check for every generation used (3.5) | server could hand you a fabricated seed |
| prevs decryption failures = hard error; RKM length 32 | integrity |
| Implicit teams: chain-derived display name == requested name (4.2) | else the server maps names to arbitrary teams |
| Server `id` echoes requested `id` | trivial |

### 5.2 Verification of tail freshness / consistency: Merkle (implemented, see `merkle.md` §4.2)
Go always (unless cached and fresh) fetches the Merkle leaf for the team (`merkleLookupWithHidden`,
`loader_ctx.go:233`, `LookupTeamWithHidden`) giving `(seqno, linkID)` of the chain tail, and requires
the loaded tail to match (`loader.go:~860 "wrong sigchain link ID"`; any returned link with seqno >
leaf seqno is a "green link" -> retry). It also records `body.merkle_root` of links (`chain.go:817`,
used by audits/ordering proofs).
Deferring: the server can (a) **rollback / freeze** the team chain (show an older tail, hide a removal
or a key rotation, so you encrypt to an ex-member or an old key), (b) **fork** (show different chains
to different clients), (c) equivocate on team name/ID mappings. Without an independently anchored eldest KID (Merkle), the server can also substitute a *different, coherent* identity (fake eldest key + chain) for a remote user or team it has never been seen by this client; it cannot forge links under keys the client already pinned.
Mitigation if deferring: treat every load as "server-trusted for freshness", display no stronger
security claim, and cache the highest seen tail and refuse to go backwards.

### 5.3 Ordering proofs (user key valid at link time / admin at link time) - DEFER with risk
`proofSet` happens-before checks (`loader2.go:674 checkProofs`, `proofs.go`). Deferring lets a
*revoked or demoted* user's key (or a server holding stolen old keys) append a back-dated link that
the client accepts; it needs a key that was once legitimate. Moderate risk.

### 5.4 Team audit (`teams/audit.go`) - implemented (`crates/kbcore/src/audit.rs`)
Random probes of the team's leaf at historical Merkle roots (looked up through skip pointers from
our verified root, `merkle.md` §3.4), detecting a server that showed others a different chain or
rolled ours back. Desktop parameters: 20 pre-probes, 20 post-probes, re-audit after the tree moved
10000 roots, 4 lookups in parallel. Per audit (`auditLocked`):
1. Short-circuit if the last audit covered the chain's current length; else the last audited tail
   (`Tails[MaxChainSeqno]`, and the hidden one unless no-hidden mode) must still be in the chain
   (`checkTail`, a failure); then skip if the tree moved less than the trigger since that audit.
2. Pre-probes: random roots in `[checkpoint, HeadMerkle]` (`HeadMerkle` = link 1's
   `merkle_root.seqno`); the team's leaf must be absent at each (no one held the id earlier). Like
   Go, they are not recorded.
3. Post-probes: random roots in `[max(low, checkpoint), latest]`, `low` = the last audit's
   highest probe (its recorded team seqno is the ordering start), else `HeadMerkle`; previously
   probed roots are skipped. Each probe's tail (private triple; public for public teams), when
   seqno > 0, must be our link at that seqno; seqnos must not decrease in root order.
4. On success append `{time, MaxMerkleSeqno, MaxChainSeqno, MaxHiddenSeqno, MaxMerkleProbe}`, the
   tails and probes; on failure keep the probes to retry first next time.
Restricted bots and ancestors loaded as subteam readers are audited without the hidden chain
(`STANDARD_NO_HIDDEN`). Go audits synchronously in the load and fails it; rustkeybase audits in
the background (one team at a time, after each verified load) and shows a failure as a warning on
the team ("Keybase is buggy, please report this: ..."). Network errors are retried silently.

### 5.5 Box audit (`teams/box_audit.go`, `box_public_summary.go`) - implemented except rotation
For writers+ in closed teams: the members' per-user keys as of the latest key rotation must still
be their keys now (otherwise someone rotated their PUK, e.g. revoked a device, and the team key
should be rotated). Summaries (`calculateSummaryAtMerkleSeqno`): for every current UV (and, in a
subteam, every ancestor admin) a checkpoint root - the latest PTK link's `merkle_root` (visible
or hidden link), or for the past summary the UV's latest role-change link's root if later; the
user's leaf at that root gives their public chain seqno; the PUK of that
incarnation with the highest seqno <= the chain seqno (none if the incarnation was reset by then:
its reset's `merkle_root.seqno` from the verified reset chain is <= the root, even if the
new incarnation reuses the eldest key); table uid -> max PUK seqno. Past vs. current (at the current
root) must be equal. A last rotation before the checkpoint is not audited. Go retries a failed
audit with a rotation (`team.Rotate`), and after 6 failed attempts jails the team (loads then
fail with "Keybase had a problem loading a team..."). rustkeybase does the same: a retry
that fails again rotates the team (visible `rotate_key`) and audits once more; audits run daily
(hourly while failing); the warning shows after 6 failed attempts. One audit per team at a time. Matches the
official client live (`keybase audit box --attempt`: FAILURE_RETRYABLE / OK_VERIFIED on the same
teams).

Queued audits reload the verified team before comparing member keys. An ancestor is taken
from the fresh descendant load that authorized access, preserving subteam-reader context;
failed reloads never fall back to the queued snapshot. Recovery retracts the exact warning
previously reported to the GUI, without dismissing a newer or unrelated error.

### 5.6 Hidden-chain ratchets and blind tree - ratchets implemented (`merkle.md` §4.2); blind tree not served
Parse `hidden` (mandatory) but skip ratchet cross-checks and blind-tree commitment checks. Deferring:
the server can withhold the newest hidden rotation(s)/links: you stay on an older generation (key
rollback / "freeze"), and can't see rotations that removed someone. It cannot forge keys. Seed-check
(2.6) is cheap and should be done: it ties new hidden gens to seeds you hold.

### 5.7 Signer validation of hidden links - recommended extra
Go does not appear to verify that hidden-link signer KIDs belong to team members. rustkeybase
(implemented): the signer UV (from `s.u,s.e` + KID) must be a writer+ at the parent-chain location
`p`; with an admin pointer `a` into this team, also admin+ at that seqno (and still writer+ at
`p`, so an old promotion does not cover a later demotion or removal); into an ancestor,
`assertBecameAdminAt` there, and if demoted there since, the hidden link must be pinned by a
visible link's ratchet (at it or a later hidden link) and that visible link must be in the
team's Merkle leaf at the demotion's root (the hidden chain has no leaf of its own); otherwise
the load fails.

### 5.8 Identify / peg / reset checks (user-level) - DEFER
Resolving names and checking proofs/resets for each implicit-team member (`resolve.go:verifyResolveResult`,
chat `identify`). Deferring: you may talk to a team with an unexpected (but chain-valid) member set.
The name==members equality check in 5.1 still protects the name->members binding for Keybase
usernames (given verified UID<->username from the user chain).

---------------------------------------------------------------------------------------------------

## 6. Minimal algorithm (checklist)

```
load_team(id):
  raw = GET team/get id=<id> public=<bit> low=0 per_team_key_low=0 hidden_low=0
  assert raw.id == id
  state = None; prev = None
  for L in raw.chain:
     link = unpack(L)                       # 2.1; stubs only via s2
     check_stub_policy(link)
     chain-continuity(link, prev, state)    # 2.2 A
     if not stub:
        inner/outer match; verify sig; resolve signer (uid,kid)->UV; authorize; apply (2.2 F, 2.3, 2.4)
     prev = LinkID(link)
  hidden = [import_and_verify_sig3(h) for h in raw.hidden]; check sequence; merge PTKs; no gen overlap
  assert generations {1..N} contiguous
  (v1 may now trust the tail; later: merkle leaf must equal (last seqno, last LinkID))
  if me.role in {READER..OWNER, BOT}:
     seeds = open_box + prevs (3.2, 3.3); for g in seeds: check KIDs vs chain (3.5)
     rkms[app][gen] = raw.reader_key_masks
  return {members, roles, ptks, seeds, rkms}

chat_key(team, gen): derive(seed_gen,"Keybase-Derived-Team-NaCl-Chat-1") XOR rkm[CHAT][gen]
```

---------------------------------------------------------------------------------------------------

## 7. Open questions / risks

1. **Hidden chain + signers**: Go does not verify hidden-link signers against team membership
   (no code path found; only `checkNeedRotate` uses the signer). I could not find where, e.g., a
   hidden link signed by an arbitrary self-asserted KID is rejected on first load without cached
   seeds. Risk: a malicious server could forge a hidden rotation to a PTK it controls if the client
   has no older seed to seed-check against (only the reverse sig, which the forger can produce).
   Mitigate with 5.7 and by requiring the seed check against a seed opened from a `box`/prevs chain.
2. **Byte-exactness of sig3 re-encoding** (reverse-sig verification): resolved against Go-generated
   vectors (2.6 step 3). The outer sig3 link hash is `sha256(msgpack(outer))`;
   I assumed raw received outer bytes equal Go's re-encode.
3. **Stubbed `settings` links with key rotation** (2.2 B caveat): unclear how a reader is expected to
   learn the new PTK public keys when such a link is stubbed. Conservative fallback: request those
   seqnos unstubbed via `seqnos=` (allowed? the server decides by permission) or fail.
4. **`low` / `per_team_key_low` exact server semantics** are inferred from client behaviour, not from
   server code (not in repo). Start with all-zero lows. The inclusivity of `low` (links > low) is
   inferred.
5. **Server-side RKM semantics** are inferred (client only consumes). Treat the "implicit admins can't
   read chat" explanation as a hypothesis. Practical rule: a missing CHAT RKM at a needed generation
   is a hard error (do not fall back to a zero mask).
6. **Invite ID format** and `used_invites`/seitan internals: only needed for creating invites;
   `NewInviteID` wasn't read. For creating impteams with SBS/PUK-less users (4.4) read `teams/invite*`
   and `teams/seitan*` first.
7. **`sig/multi` posting payload** (4.4 step 8): `per_team_key.public_summary` is base64 of the encoded
   table in the Go struct (`EncodeToString`) while the in-link `box_summary_hash` is a hex sha256;
   double-check against a captured request. Several fields (e.g. `client` blob contents, `expire_in`
   value `SigExpireIn`, `eldest_kid` in `key`) were not pinned down here.
8. **PUK-at-seqno** lookup (3.2): relies on the user-sigchain spec's `per_user_key` seqno -> seed map
   incl. the prev chain for old PUKs. A device that was provisioned after a team box was written may
   lack older PUKs; recovering them uses the PUK prev chain (`libkb/per_user_key.go`).
9. **Subteams** (§2.7): implemented and live-tested (members, readers through a subteam-reader
   parent, implicit admins, a deep subteam). Not covered live: renames and deletions of
   subteams, and demoted implicit admins' happens-before proofs (unit-tested only).
10. **go-codec quirks**: `OuterLinkV2` optional trailing fields, `omitempty` not working for arrays
    (comment at `chain_link_v2.go:340`), msgpack map key ordering of inner sig3 links (struct field
    order), and ints encoded as the smallest width. Write decoders tolerant of both str/bin where the
    Go side reads `string`/`[]byte` interchangeably.
11. **Public implicit teams** (public chat): zero key; nothing to verify cryptographically beyond the
    chain; read-only by non-members; `box` is absent; session optional.
12. **Per-team-key generation numbering when hidden rotations exist**: the visible `per_team_key.generation`
    values and hidden `g` values share one counter; I enforce contiguity of the union (stricter than
    Go). If real data violates this, relax to "no duplicates, latest = max".
