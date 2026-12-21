# Identify, proofs, following and device revocation: implementation spec

Extracted from the official Go client at `/home/user/src/keybase-client/go` (same tree as `auth-keys.md`).
Citations are `path:line` relative to `go/`. This covers S2 (identify) and the key-writing parts of F7
(follow/unfollow, device revoke). Everything here runs off the chat critical path in rustkeybase.

Contents: 1 legacy sigchain links (PGP), 2 the identity table, 3 PVL and the Merkle-anchored kits,
4 checking one proof, 5 identify (tracking diffs, outcome, caching), 6 follow/unfollow (track links),
7 device revoke (PUK rotation), 8 profile data, 9 what rustkeybase does differently.

---------------------------------------------------------------------------------------------------

## 1. Legacy sigchain links (why `chris`/`max` failed with "no body.key.kid")

Old accounts start with v1 links signed by a **PGP** key (`sig` is a `-----BEGIN PGP MESSAGE-----`, the payload has
`body.key.fingerprint` + `key_id` but no `body.key.kid`). Go (`libkb/chain_link.go:640-660`, `:885-925`):
- `kid` comes from `body.key.kid`; else from the v2 outer link's signer; else from the server's per-link `kid`
  field of `sig/get`. Payload/server/outer KIDs must agree when present (`ChainLinkKIDMismatchError`).
- `body.key.eldest_kid` absent means "eldest = signing kid" (pre-eldest chains).
- Signatures are checked only on links that modify keys (eldest/sibkey/subkey/pgp_update), carry revocations, or are
  the last link of the subchain (`verifySubchain`, `libkb/sig_chain.go:812-832`). The rest are authenticated by the
  hash chain (and the Merkle-anchored tail). For PGP links this means a real OpenPGP verification
  (`PGPKeyBundle.VerifyString`) against the user's PGP key from `public_keys.all_bundles`, then the signed literal
  data must equal `payload_json`.
- PGP KID (`libkb/pgp_key.go:604-631`): `0x01 || algo || SHA256(primary public-key packet body without its first 6
  bytes [version, ctime, algo]) || 0x0a`, i.e. the hash of the public MPIs.
- The first link of an old chain is often a `web_service_binding` "self-sig" (no `service`), which
  `InsertEldestLink` accepts as the eldest (PGP) key without a signature check.
- `sig_id` of a link = `SHA256(signature body)` (+ suffix `0f`): the base64-decoded NaCl packet, or the dearmored PGP
  message (`libkb/sig.go:43-73`). `GetArmoredSig` is the server's `sig` string; proofs embed that body.

rustkeybase: `user.rs` takes the KID with the same precedence and checks agreement; PGP-signed links that Go verifies
are verified with `pgp.rs` (rpgp) against PGP bundles whose KID we compute ourselves; PGP-signed links Go would not
verify are accepted unverified as before. The last link and key links must still verify.

## 2. The identity table (`libkb/id_table.go`)

Built from the **current subchain** only (`populate`, `:1485-1522`), skipping stubbed links (`hasStubs`).
- `web_service_binding` (`ParseWebServiceBinding`, `:516-535`): `body.service` is either
  - social: `{name, username}` → `SocialProofChainLink` (key = service name, last-writer-wins per service); a name not
    in `RemoteServiceTypes` (`libkb/constants.go:482-494`) is a generic (parameterized) social proof, proof type 9;
  - web: `{protocol: "http:"|"https:", hostname}` → `http`/`https`, or `{protocol: "dns", domain}` → `dns`
    (`ParseServiceBlock`, `:476-513`); several web proofs may be active.
  - no `service`: a self-sig (keybase), not a remote proof.
- Revocations by `revoke.sig_id(s)` in **any** later link mark the target link revoked (`insertLink`, `:1396-1407`).
- `track` links (`body.track.{id, basics.username, key, pgp_keys, seq_tail, remote_proofs}`) per tracked username;
  an `untrack` (`body.untrack.{id, basics.username}`) revokes all earlier tracks of that username (`:1172-1182`). The
  active track of a username is the newest non-revoked one, and its `track.id` must equal the uid
  (`TrackChainLinkFor`, `:1574-1595`).
- `cryptocurrency` (`body.cryptocurrency.{type,address}`) and `wallet.stellar` are displayed, not checked.
- Coinbase proofs (type 5) are defunct and skipped (`isProofTypeDefunct`).
- Active proofs (`RemoteProofLinks.active`, `libkb/remote_proof_links.go:133-165`): per table key from newest to
  oldest, dedupe by lowercased display string, stop at the first for last-writer-wins services. A revoked link is
  not active but still counts: for a last-writer-wins service the newest link decides even when revoked (then the
  service has no proof; chris's facebook), and a revoked web/DNS proof hides older links to the same place.

Proof type numbers (`keybase1.ProofType`): keybase 1, twitter 2, github 3, reddit 4, coinbase 5, hackernews 6,
facebook 8, generic_social 9, generic_web_site 1000 (http/https), dns 1001, rooter 100001.

## 3. PVL and the Merkle-anchored kits (`merklestore/store.go`, `pvl/init.go`, `externals/init.go`)

The signed Merkle root body carries `pvl_hash` and `proof_services_hash` (`libkb/merkle_client.go:397-398`).
`MerkleStore.getKitString`: take a fresh root (refresh if older than `MerkleStoreShouldRefresh`), read the hash, then
`GET merkle/pvl?hash=<h>` (resp. `merkle/proof_params?hash=<h>`), no session. The reply's `kit_json` (a string) must
hash to it: `hex(SHA512(kit_json)) == hash`. The kit is `{"kit_version", "ctime", "tab": {"<version>": <entry>}}`;
PVL uses entry `"1"` (`pvl.SupportedVersion`), param proofs entry `"1"`. Go caches the kit in memory and LevelDB keyed
by hash.

PVL entry (`pvl/parse.go`): `{"pvl_version": 1, "revision": n, "services": {"<service>": [script, ...]}}`, unknown
service names ignored. A script is a list of instructions, each exactly one of: `assert_regex_match{pattern,
case_insensitive, multiline, from, negate}`, `assert_find_base64{needle:"sig", haystack}`, `assert_compare{cmp:
exact|cicmp|stripdots-then-cicmp, a, b}`, `whitespace_normalize{from, into}`, `regex_capture{pattern, multiline,
case_insensitive, from, into[]}`, `replace_all{old,new,from,into}`, `parse_url{from,path,host,scheme}`,
`fetch{kind: string|json|html, from, into}`, `parse_html{from}`, `selector_json{selectors, into}`,
`selector_css{selectors, attr, data, multi, into}`, `fill{with, into}`; each may carry `error: [STATUS, desc]`
(desc may contain `%{reg}`), which replaces the step's error unless that is `INVALID_PVL` (`replaceCustomError`).
Extra keys at the instruction level are ignored (the live github script has one).

Interpreter (`pvl/interp.go`): registers are named, set-once, `^[a-z0-9_]+$`; some are *banned* (reading or setting
them is `INVALID_PVL`). Initial registers (`setupRegs`, `:236-310`): `hint_url` (the sig hint's `api_url`),
`username_service` (remote username; banned for dns/web), `username_keybase`, `sig` (std base64 of the sig body),
`sig_id_medium` (url-base64 of the 32-byte sig id, no padding), `sig_id_short` (first 27 bytes), `hostname`
(dns/web only, banned otherwise), `protocol` (web only: `http`/`https` canonicalized from `http:`/`https:`).
- Regexes must start with `^` and end with `$`; `%{reg}` is substituted regex-escaped; flags `(?i)`/`(?m)` prefixed.
  Go's RE2 syntax = Rust `regex`.
- `assert_find_base64`: split the haystack into lines, join runs of lines matching
  `^\s*(([a-zA-Z0-9/+_-]+)(={0,3}))\s*$` (a line with `=` padding ends a block), std-base64-decode each block and
  compare with the sig body (`libkb/base64_finder.go`).
- `whitespace_normalize`: split on `\s+`, drop empty first/last, join with one space.
- `fetch`: at most one per script; `string` stores the body in `into`; `json`/`html` keep the document (no `into`).
  HTTP errors map via `XapiError` (`libkb/errors.go:128-148`): 3xx→HTTP_300 (230), 4xx→HTTP_400 (240) except
  429→HTTP_429 (129), 5xx→HTTP_500 (150), other failures INTERNAL_ERROR (170).
- `selector_json` (`jsonhelpers.AtSelectorPath`): int = python-style index, string = key, `{"all":true}` = every
  child; results that are int/string/bool are stringified and joined by a space; none → CONTENT_FAILURE.
- `selector_css` (goquery): string = `Find` (descendants), int = `Eq` (python index), `{"contents":true}` =
  children incl. text nodes; result text (`Text()` of each node, space-joined), `attr`, or `data` (node data); zero
  matches → CONTENT_FAILURE, more than one without `multi` → CONTENT_FAILURE.
- Scripts of a service are tried in order; the first success wins; one failure is returned as is, several as
  "Multiple errors" with the first status. `INVALID_PVL` is reported as a generic message.
- DNS (`runDNS`, `:430-560`): for `<domain>` then `_keybase.<domain>`, look up TXT records; for each record run every
  script with the extra register `txt`; NOT_FOUND if none matched. Lookup failure → DNS_ERROR (107).
- Before running: dns/web hostnames must be a bare domain (`validateDomain`: no port, path, user, IP; last label
  non-numeric), web protocol must be http/https, else BAD_SIGNATURE.

Generic social proofs (`externals/proof_service_generic_social.go`) do not use PVL: the param-proof kit lists
service configs `{domain, display_name, username{re,min,max}, check_url, check_path, profile_url, ...}`. Check:
validate the remote username, `GET check_url` with `%{username}` replaced, select `check_path`; exactly one result,
an array of `{kb_username, sig_hash}`; success iff some entry has `kb_username == ours` and `sig_hash` equal to the
link's sig id (NOT_FOUND otherwise). `profile_url` gives the human URL.

## 4. Checking one proof (`IdentityTable.proofRemoteCheck`, `libkb/id_table.go:1766-1880`)

1. Load the PVL kit (failure → MISSING_PVL 172).
2. Sig hint for the link's sig id from `GET sig/hints?uid=<uid>&low=0` (no session): `{hints: [{sig_id, remote_id,
   api_url, human_url, proof_text_check}], version}`; missing → NO_HINT (306). The hint is server data; the PVL script
   validates `api_url`'s shape against the proof.
3. A checker per table key; unknown service → UNKNOWN_TYPE (305).
4. Proof cache by sig id and PVL hash (`libkb/proof_cache.go`, persisted in LevelDB): FRESH success < 6h
   (`ProofCacheMediumDur`), AGED success < 48h, hard failure FRESH < 30 min, soft errors (100..199) and PVL problems
   never cached-fresh. A FRESH entry is used without fetching.
5. Mode (`ProofCheckerMode`): **passive** unless the user is identifying actively or the proof was tracked in a
   non-NONE/UNCHECKED state; DNS and web proofs are *not fetched* in passive mode (UNCHECKED 171).
6. A soft error with a non-rancid successful cache entry is snoozed (reported OK, not cached).
7. Checks run concurrently, one goroutine per proof (`IdentityTable.Identify`, `:1671-1702`).

`ProofErrorToState` (`libkb/errors.go:49-64`): ok → OK(1), NO_HINT → SIG_HINT_MISSING(10), UNKNOWN_TYPE →
UNKNOWN_TYPE(9), UNCHECKED → UNCHECKED(11), anything else → TEMP_FAILURE(2).

## 5. Identify: tracking diffs and outcome (`libkb/identify_state.go`, `libkb/track.go`, `identify_outcome.go`)

The tracker's own active track link for the user (from **our** identity table) is the `TrackLookup`: its
`remote_proofs[].remote_key_proof` give `{state, proof_type, check_data_json}`, parsed like service blocks
(`convertTrackedProofToServiceBlock`, `id_table.go:713-742`).
- Per active proof: `ComputeTrackDiff` — social: none tracked for the service → NEW; tracked name differs → CLASH
  ("CHANGED from ..."); web: hostname tracked under the protocol → NONE, https upgrade of a tracked http → UPGRADED,
  else NEW. Remote diff (`ComputeRemoteDiff`): observed state == tracked → none; observed OK → REMOTE_WORKING;
  tracked OK and observed not → REMOTE_FAIL (breaks tracking); else REMOTE_CHANGED (breaks).
- Tracked proofs (state OK) missing from the current active set → REVOKED ("Deleted proof: ...", breaks).
- Keys: eldest KID ≠ tracked `track.key.kid`, or the user's eldest seqno > tracked `seq_tail.seqno` → NEW_ELDEST
  (breaks: the account was reset); active PGP keys not tracked → NEW; tracked PGP keys gone → REVOKED.
- `TrackStatus`: revoked → UPDATE_BROKEN_REVOKED; any breaking diff → UPDATE_BROKEN_FAILED_PROOFS; tracked and
  changes → UPDATE_NEW_PROOFS; tracked → UPDATE_OK; else NEW_ZERO_PROOFS / NEW_FAIL_PROOFS / NEW_OK.
- Identify2 result cache (`libkb/identify2_cache.go`, `constants.go:130-132`): 6h for clean results, 1h for broken,
  memory only.

The GUI shows per proof: service icon, name, status (green check / red "failed: <desc>" / changed since follow) and
for followed users a banner when tracking is broken. Chat never waits for any of this: Go's chat identify is
`CHAT_GUI` mode and only *notifies* (`chat/identify.go`), as does rustkeybase.

## 6. Follow / unfollow (`engine/track_token.go`, `engine/untrack.go`, `libkb/kbsig.go`)

Sig version 2 (`GetDefaultSigVersion`), seq type PUBLIC, no high skip (feature flag off), signed by our device
sibkey. Inner link JSON (`ProofMetadata.ToJSON2`, `kbsig.go:372-540`), canonical Go JSON (sorted keys):
```
{"body":{"key":{"eldest_kid","host":"keybase.io","kid","uid","username"},
         "merkle_root":{"ctime","hash","hash_meta","seqno"},
         "track":{...} | "untrack":{...}, "type":"track"|"untrack","version":2},
 "client":{"name","version"},"ctime","expire_in":504576000,"prev","seqno","tag":"signature"}
```
- `track` (`ToTrackingStatement`, `kbsig.go:188-242`): `key: {kid: eldest}` (+`key_fingerprint` for PGP eldest),
  `pgp_keys: [{kid, key_fingerprint}]` (omitted if none), `seq_tail: {sig_id, seqno, payload_hash}` of their public
  chain tail (null if empty), `basics: {username, last_id_change, id_version}` (the latter two from `user/lookup`
  basics when present), `id: uid`, `remote_proofs: [...]`, `entropy`: 18 random bytes std-base64 (`LinkEntropy`).
  Each remote proof (`BaseToTrackingStatement` + `remoteProofToTrackingStatement`, `kbsig.go:273-301`):
  `{ctime, etime, curr: link id, prev, sig_id, sig_type: 2, remote_key_proof: {state, proof_type,
  check_data_json}}`; check data `{name, username}` (social) / `{protocol: "https:", hostname}` / `{protocol: "dns",
  domain}`. `state` is the identify result of that proof (`ProofErrorToState`).
- `untrack`: `{basics: {username}, id: uid, entropy}`.
- Outer link (`encodeOuterLinkWithLinkID`, `chain_link_v2.go:310-360`): msgpack array `[2, seqno, prev(bin32),
  SHA256(inner)(bin32), type (3 track / 4 untrack), seqtype 1, ignore_if_unsupported false]`; signature = NaCl sig
  of the outer bytes (armored packet); link id = SHA256(outer).
- `POST follow` (session) with `sig_id_base`, `sig_id_short`, `sig`, `uid` (theirs), `type`, `signing_kid`,
  `sig_inner` (the inner JSON). Then `MerkleCheckPostedUserSig` waits until our chain shows the link.
- Before tracking Go identifies the user (the statement records the observed proof states); a stale track (someone
  else's link appeared since) is refused (`isTrackTokenStale`). Untrack requires an existing remote track.

## 7. Device revoke (`engine/revoke.go`)

1. Refuse: the last active device (`RevokeLastDeviceError`, unless forced and no PGP key), the current device unless
   `forceSelf` (the GUI first warns: "Are you sure you want to revoke your current device?" and then deprovisions).
2. KIDs = all active keys of the device (sibkey + subkey).
3. `POST downgrade/key` `kids=<comma list>` → `{downgrade_lease_id, merkle_seqno, hash_meta}`; fetch a root with
   seqno ≥ `merkle_seqno` and use it as the revoke link's `merkle_root` (`libkb/downgrade_leases.go`).
4. If the user has a PUK: new random seed, generation n+1; `prev` = msgpack `[1, nonce24, secretbox(seed_n,
   prevKey(seed_{n+1}))]` std-base64; boxes of the new seed for the encryption subkeys of **all other active devices**
   (paper keys included), sender = our device encryption key (`getPukReceivers`, `PrepareBoxesForDevices`).
   A v1 `per_user_key` link `{signing_kid, encryption_kid, generation, reverse_sig}` signed by our sibkey with the
   PUK signing key's reverse sig (`PerUserKeyProofReverseSigned`, `kbsig.go:1074-1132`); its `sigs[]` item has
   `public_keys: {signing, encryption}`.
5. A v1 `revoke` link: `body.revoke.kids = [...]`, `body.device = {id, type, status: 2}` (`RevokeKeysProof`,
   `kbsig.go:811-857`).
6. `POST key/multi` JSON `{sigs: [puk, revoke], downgrade_lease_id, per_user_key: {boxes, generation, prev}}`
   (`AddPerUserKeyServerArg`); on failure `POST downgrade/cancel`. Then `MerkleCheckPostedUserSig`.
7. With ephemeral keys (F6), Go also publishes a new user EK boxed for the remaining devices' device EKs
   (`ekLib.PrepareNewUserEK`). Not done here until F6 lands (exploding messages are not supported yet).

Team keys are not rotated by the revoking client; the server asks team admins to rotate (CLKR) later.

## 8. Profile data

`user/lookup?uid=..&fields=basics,profile,proofs_summary,pictures` (no session): `profile.{full_name, bio,
location}`, `pictures.primary.url`, `basics.{last_id_change, id_version}`. Server data: shown, never trusted for
security decisions. Follow counts use [`user/card`](https://github.com/keybase/client/blob/master/go/libkb/user_card.go).
Follower/following lists use [`user/list_followers_for_display`](https://github.com/keybase/client/blob/master/go/libkb/sync_trackers.go)
(`reverse` selects direction); opening a listed username performs the usual verified profile load.

## 9. rustkeybase differences

- Identify runs only in the background, with per-fetch (20 s) and per-proof (30 s) timeouts, never on chat paths.
  The proof cache is kept in memory and in the vault (Go persists it), keyed by sig id and PVL hash, with Go's
  freshness rules.
- Every PGP-signed proof link is verified (Go does not verify middle links); PGP key expiry is not enforced
  (Go's openpgp check doesn't either for old sigs). Facebook/coinbase proofs run their PVL (they fail as in Go).
- Reddit and some sites block non-browser clients; they fail as they do for the Go client.
- Coinbase links are dropped from the table like Go's `isProofTypeDefunct`.
- Live check (2026-12-15): `kbcli id chris` and `kbcli id max` list exactly the proofs, PGP fingerprints and
  addresses of the official `keybase id`, with the same results (reddit 403 code 240, all others OK).
- The GUI starts background (passive) identifies of the other members of a 1:1 or small group conversation when it
  is opened; results are reused for an hour (10 minutes when broken). A followed user whose identity broke gets a
  red banner in the conversation, a mark in the inbox and the problems listed on the profile. Opening the profile
  runs an active identify (web/DNS proofs fetched too).
- Follow refuses without a fresh checked identify (made just before signing); unfollow requires an active track.
- Revoke (Client and `kbcli revoke`): refuses the last device and the current device. To retire this computer,
  sign out here and revoke it from another device; revocation never deletes this computer's credentials.
  A revocation is recorded in the vault (`pending_revoke`: device, KIDs, link seqno, lease) before the lease is
  taken and again with the lease before `key/multi` is posted. While it is recorded, key publication waits (user and
  team EKs, team changes and creation, implicit team creation, another revoke): it settles when our anchored chain
  shows the device's keys revoked (applied) or moves past the link's seqno with them active (never landed); nothing
  else clears it (no timeout; a cancelled lease proves nothing while the chain may lag). A definitive refusal of the
  first post clears it; a record without a lease (and no revocation running) was never posted. The device list remains
  available and marks an unsettled target with Retry revocation. An explicit retry is allowed only for that target.
  It attempts to cancel the old lease, then prepares a fresh request while retaining the original barrier. Cancellation
  errors (including lost replies) do not settle the revocation or prevent requesting a new lease. Preparation failures
  leave the old record in place. Before posting, the replacement must name the same device and KIDs and have a seqno
  no earlier than the original, so its barrier covers either request. A refusal of the retry cannot clear it: the first
  request might already have landed while the anchored chain lags. Sign-out still requires settlement.
  Publishers hold the read side of
  a lock through their post, a revocation the write side from recording through settlement (after the EK keygen
  lock), and our refreshed self is installed before the record is cleared.
  As Go's `RevokeEngine`, a new user EK signed by the new PUK goes in the same `key/multi` call (`user_ek:
  {sig, boxes}`), boxed for the non-stale device EKs of our devices except the revoked one, under the EK keygen
  lock; if it cannot be made (no device EKs, paper-key-only mode, a failed request) the revocation goes ahead
  without it, and devices make one when they next need it. Verified live: revoking a throwaway device moved the
  user EK from generation 8 to 9; exploding messages then went both ways between rustkeybase and the official
  A and B devices, and generation 9 stayed current (no client found it invalid). Official devices pick up the new PUK generation lazily: Go's
  `keybase decrypt` uses the local keyring without syncing, so a PUK-only message to oneself fails on another
  official device until something syncs its keyring (any team load boxed for the new generation does); this is
  the same after a revoke made by an official client on another device. Verified live: after such a sync the
  official device of A decrypts with generation 7 made by rustkeybase.
- Profiles show follower/following counts and clickable display lists, loaded independently
  of proof checks. Lists use the official client's `user/list_followers_for_display` with
  `reverse=0` for followers and `reverse=1` for following, `autoCamel=1`, and `caller_uid`.
  Counts come from `user/card`'s `follow_summary`. These are server display data; selecting
  a person opens their ordinary verified profile. Back/Escape restores the previous list
  and page. Only the current page's avatars are requested, honoring the account's avatar setting.
- Proof fetches reach only public addresses: names resolve through a resolver that drops non-public addresses
  (loopback, private, link-local, CGNAT, multicast, documentation, reserved; IPv4 in IPv6 judged as IPv4), IP
  literals are checked on the first request and every redirect, and no proxy is used. DNS TXT lookups use only
  `/etc/resolv.conf` (Go falls back to Google's resolvers; we do not): no answer is a soft `DNS_ERROR`, shown as
  "couldn't check" like other soft (temporary) failures.
- PGP bundles come from the server and only the primary key is bound by the KID: a subkey is used to verify only if
  every binding signature on it is valid, one marks it signing-capable (with a valid back-signature), and it is not
  revoked. Bundle parsing and PGP-signed chain verification run on two bounded blocking workers; signed data larger
  than expected (the link payload; 1 MiB at most) is refused while decompressing.
- The GUI merges a background identify that arrives after a full (profile) one: its follow state and warnings are
  newer; proof rows it left unchecked keep the full identify's result.
