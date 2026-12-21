use super::*;

const UID: &str = "00112233445566778899aabbccddee19";
const ALICE: &str = "aa000000000000000000000000000019";
const BOB: &str = "bb000000000000000000000000000019";
const KEY: [u8; 32] = [7; 32];

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("kbcore-cache-{}", hex::encode(random_bytes::<8>())));
    std::fs::create_dir_all(&d).unwrap();
    d.join("vault.bin.cache")
}

fn typ_of(b: &Body) -> i64 {
    match b {
        Body::Text { .. } => chat::MT_TEXT,
        Body::Attachment(_) => chat::MT_ATTACHMENT,
        Body::AttachmentUploaded { .. } => chat::MT_ATTACHMENTUPLOADED,
        Body::Edit { .. } => chat::MT_EDIT,
        Body::Delete { .. } => chat::MT_DELETE,
        Body::Reaction { .. } => chat::MT_REACTION,
        Body::DeleteHistory { .. } => chat::MT_DELETEHISTORY,
        Body::Join => chat::MT_JOIN,
        _ => chat::MT_SYSTEM,
    }
}

fn msg(id: u64, sender: &str, body: Body) -> Item {
    let ctime = 1_700_000_000_000 + id as i64 * 1000;
    Item {
        id,
        ctime,
        msg: Ok(Message {
            id,
            ctime,
            typ: typ_of(&body),
            sender_uid: sender.into(),
            sender_device: "dd".repeat(16),
            sender_name: if sender == ALICE { "alice".into() } else { "bob".into() },
            device_name: "laptop".into(),
            revoked_later: id.is_multiple_of(7),
            past_incarnation: false,
            sender_eldest_seqno: 1,
            body,
            header_hash: [id as u8; 32],
            body_hash: Some([(id >> 8) as u8; 32]),
            prev: vec![(id.saturating_sub(1), [1; 32])],
            outbox_id: vec![9; 16],
            bot_uid: None,
        }),
        explode: None,
        sender: None,
            cached_edit: None,
    }
}

fn text(id: u64, sender: &str, t: &str) -> Item {
    msg(id, sender, Body::Text { body: t.into(), reply_to: None })
}

fn page(conv: &[u8], from: u64, to: u64, start: bool) -> Ingest {
    Ingest {
        conv: conv.to_vec(),
        items: (from..=to).map(|i| text(i, ALICE, &format!("message number {i} zebracanary"))).collect(),
        covered: Some((from, to, start)),
        ..Default::default()
    }
}

/// A commit as the client does it, with the vault's generation kept in `g`.
fn commit(e: &mut Engine, g: &mut u64, changes: Vec<Change>) {
    if let Some(p) = e.prepare(changes).unwrap() {
        *g = p.generation();
        e.finish(p).unwrap();
    }
}

fn texts(e: &mut Engine, conv: &[u8]) -> BTreeMap<u64, String> {
    let (lo, hi, _) = e.range(conv).unwrap();
    e.read(conv, lo, hi)
        .into_iter()
        .map(|r| match &r.kind {
            Kind::Msg(m) => (
                r.id,
                match &m.body {
                    Body::Text { body, .. } => body.clone(),
                    Body::Deleted => "<deleted>".into(),
                    other => format!("{other:?}"),
                },
            ),
            Kind::Exploding { .. } => (r.id, "<exploding>".into()),
            Kind::Failed => (r.id, "<failed>".into()),
        })
        .collect()
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn grep(dir: &Path, needle: &[u8]) -> bool {
    files(dir).iter().any(|f| {
        let d = std::fs::read(dir.join(f)).unwrap();
        d.windows(needle.len()).any(|w| w == needle)
    })
}

#[test]
fn roundtrip_files_and_no_plaintext() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    let mut p = page(&conv, 1, 600, true);
    p.items[10] = msg(
        11,
        BOB,
        Body::Text {
            body: "a reply".into(),
            reply_to: Some(3),
        },
    );
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    assert_eq!(g, 1);
    assert_eq!(e.range(&conv), Some((1, 600, true)));
    let got = e.read(&conv, 1, 600);
    assert_eq!(got.len(), 600);
    let m = got[10].message().unwrap();
    assert_eq!(m.sender_uid, BOB);
    assert_eq!(m.body, Body::Text { body: "a reply".into(), reply_to: Some(3) });
    assert_eq!(m.prev, vec![(10, [1; 32])]);
    assert_eq!(m.header_hash, [11; 32]);
    assert!(got[6].message().unwrap().revoked_later);
    // Three chunks (ids 0-255, 256-511, 512-767) and the manifest, all sealed.
    assert_eq!(files(&dir).len(), 4);
    assert!(!grep(&dir, b"zebracanary"));
    assert!(!grep(&dir, b"alice"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        for f in files(&dir) {
            let mode = std::fs::metadata(dir.join(&f)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{f}");
        }
    }
    // Sizes are padded, and the status counts what is on disk.
    let s = e.status();
    let on_disk: u64 = files(&dir).iter().map(|f| std::fs::metadata(dir.join(f)).unwrap().len()).sum();
    assert_eq!(s.bytes, on_disk);
    assert_eq!((s.conversations, s.chunks, s.messages), (1, 3, 600));
    for c in e.m.convs.values().flat_map(|e| e.chunks.values()) {
        assert_eq!((c.size as usize - HEADER_LEN - NONCE_LEN - TAG_LEN) % PAD, 0);
    }
    // Reopened with the vault's generation: the same.
    drop(e);
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    assert_eq!(texts(&mut e, &conv).len(), 600);
    // Another key or account opens nothing (and clears it).
    drop(e);
    let mut other = Engine::open(&dir, &KEY, BOB, g).unwrap();
    assert_eq!(other.range(&conv), None);
    assert_eq!(files(&dir), Vec::<String>::new());
    assert!(other.prepare(vec![]).unwrap().is_none());
    remove_dir(&dir).unwrap();
}

#[test]
fn upgrading_discards_false_coverage_but_keeps_deletions() {
    // Older tail sync could claim 161..260 after storing only 251..260.
    // Write its actual named manifest with that false lower bound.
    #[derive(Serialize)]
    struct LegacyManifest<'a> {
        generation: u64,
        convs: &'a BTreeMap<String, ConvEntry>,
        kept: &'a BTreeMap<String, Kept>,
    }
    let dir = tmpdir();
    let mut g = 0;
    let conv = [1u8; 32];
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let mut p = page(&conv, 251, 260, false);
    p.items[8] = msg(259, ALICE, Body::Delete { targets: vec![201] });
    p.items[9] = msg(260, BOB, Body::DeleteHistory { upto: 180 });
    p.admin.insert(260);
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    e.m.convs.get_mut(&hex::encode(conv)).unwrap().lo = 161;
    let old = LegacyManifest { generation: g, convs: &e.m.convs, kept: &e.m.kept };
    let plain = rmp_serde::to_vec_named(&old).unwrap();
    let sealed = seal(&KEY, KIND_MANIFEST, g, &manifest_context(UID), &plain).unwrap();
    std::fs::write(dir.join(MANIFEST), sealed).unwrap();
    drop(e);

    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    assert_eq!(e.range(&conv), None);
    assert_eq!(files(&dir), vec![MANIFEST.to_string()]);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 161, 258, false))]);
    drop(e);
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    assert_eq!(e.range(&conv), Some((161, 258, false)));
    let rows = texts(&mut e, &conv);
    assert_eq!(rows[&179], "<deleted>");
    assert!(rows[&200].starts_with("message number 200"));
    assert_eq!(rows[&201], "<deleted>");
    remove_dir(&dir).unwrap();
}

#[test]
fn a_queued_search_read_cannot_discard_a_rewritten_chunk() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    let top = BLOCK + 1;
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, top, true))]);
    let queued = e.jobs(&conv, top, top).pop().unwrap();

    // While the search waits for a worker, a push rewrites the newest chunk.
    let push = Ingest {
        conv: conv.to_vec(),
        items: vec![text(top + 1, BOB, "new arrival")],
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(push)]);
    assert!(queued.run().is_err(), "the original file is gone");
    assert!(!e.bad_block(&conv, queued.block, queued.version));
    assert_eq!(e.range(&conv), Some((1, top + 1, true)));
    commit(&mut e, &mut g, vec![]);
    let mut reopened = Engine::open(&dir, &KEY, UID, g).unwrap();
    let all = texts(&mut reopened, &conv);
    assert_eq!(all.len() as u64, top + 1);
    assert_eq!(all[&(top + 1)], "new arrival");
    remove_dir(&dir).unwrap();
}

#[test]
fn chunks_are_bound_to_their_place() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let (a, b) = ([1u8; 32], [2u8; 32]);
    commit(
        &mut e,
        &mut g,
        vec![Change::Ingest(page(&a, 1, 600, true)), Change::Ingest(page(&b, 1, 600, true))],
    );
    let chunk = |e: &Engine, c: &[u8], block: u64| e.m.convs[&hex::encode(c)].chunks[&block].clone();
    // Swapped between conversations, or moved to another position (even with the manifest's
    // hash adjusted, as if the manifest were forged): authentication fails, and the chunk is
    // dropped with what is older.
    for (src, dst) in [((a, 1u64), (b, 1u64)), ((a, 0), (a, 1))] {
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        let s = chunk(&e, &src.0, src.1);
        let d = chunk(&e, &dst.0, dst.1);
        let data = std::fs::read(dir.join(&s.file)).unwrap();
        let saved = std::fs::read(dir.join(&d.file)).unwrap();
        std::fs::write(dir.join(&d.file), &data).unwrap();
        e.m.convs.get_mut(&hex::encode(dst.0)).unwrap().chunks.get_mut(&dst.1).unwrap().hash =
            hex::encode(sha256(&data));
        let got = e.read(&dst.0, 0, 600);
        assert!(got.iter().all(|r| r.id >= 512), "only the chunk above survives");
        assert_eq!(e.range(&dst.0), Some((512, 600, false)));
        std::fs::write(dir.join(&d.file), &saved).unwrap();
    }
    // A corrupted byte, or an older version of the same chunk: rejected by the hash.
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let c = chunk(&e, &a, 2);
    let mut data = std::fs::read(dir.join(&c.file)).unwrap();
    let n = data.len();
    data[n - 5] ^= 1;
    std::fs::write(dir.join(&c.file), &data).unwrap();
    assert!(e.read(&a, 0, 600).is_empty());
    assert_eq!(e.range(&a), None, "the top chunk failed: nothing is left");
    // The next commit persists that, and deletes the bad file.
    commit(&mut e, &mut g, vec![]);
    assert!(!files(&dir).contains(&c.file));
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    assert_eq!(e.range(&a), None);
    assert_eq!(texts(&mut e, &b).len(), 600);
    remove_dir(&dir).unwrap();
}

#[test]
fn rollback_never_resurrects_deleted_messages() {
    let dir = tmpdir();
    let snapshot = dir.with_extension("old");
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 100, true))]);
    // Snapshot of the files at this generation.
    std::fs::create_dir_all(&snapshot).unwrap();
    for f in files(&dir) {
        std::fs::copy(dir.join(&f), snapshot.join(&f)).unwrap();
    }
    // Alice deletes message 50 (its chunk is rewritten without the text).
    let del = Ingest {
        conv: conv.to_vec(),
        items: vec![msg(101, ALICE, Body::Delete { targets: vec![50] })],
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(del)]);
    assert_eq!(texts(&mut e, &conv)[&50], "<deleted>");
    assert_eq!(e.range(&conv), Some((1, 101, true)));
    drop(e);
    // The old files are put back (manifest and chunks): the old manifest's generation is not the
    // vault's, so everything is dropped instead.
    for f in files(&snapshot) {
        std::fs::copy(snapshot.join(&f), dir.join(&f)).unwrap();
    }
    let e = Engine::open(&dir, &KEY, UID, g).unwrap();
    assert_eq!(e.range(&conv), None);
    assert!(files(&dir).is_empty());
    drop(e);
    // Only the old chunk put back under the current manifest: its hash is not the manifest's.
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 100, true))]);
    let del = Ingest {
        conv: conv.to_vec(),
        items: vec![msg(101, ALICE, Body::Delete { targets: vec![50] })],
        ..Default::default()
    };
    let before = e.m.convs[&hex::encode(conv)].chunks[&0].file.clone();
    let old = std::fs::read(dir.join(&before)).unwrap();
    commit(&mut e, &mut g, vec![Change::Ingest(del)]);
    let now = e.m.convs[&hex::encode(conv)].chunks[&0].file.clone();
    assert!(!files(&dir).contains(&before), "the replaced chunk is deleted");
    std::fs::write(dir.join(&now), &old).unwrap();
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    assert!(e.read(&conv, 1, 101).is_empty());
    std::fs::remove_dir_all(&snapshot).unwrap();
    remove_dir(&dir).unwrap();
}

#[test]
fn interrupted_commits() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 300, true))]);
    let committed = files(&dir);
    // Crash after the chunks were written, before the vault saved the generation: the old
    // state is intact and the new files are garbage.
    let p = e.prepare(vec![Change::Ingest(page(&conv, 301, 700, false))]).unwrap().unwrap();
    assert!(files(&dir).len() > committed.len());
    drop(p);
    drop(e);
    std::fs::write(dir.join(".manifest.0123.tmp"), b"half a manifest").unwrap();
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    assert_eq!(files(&dir), committed);
    assert_eq!(texts(&mut e, &conv).len(), 300);
    // Crash after the vault saved the generation, before the manifest: the manifest is
    // behind the vault, so the cache is dropped.
    let p = e.prepare(vec![Change::Ingest(page(&conv, 301, 700, false))]).unwrap().unwrap();
    let vault_gen = p.generation();
    drop(p);
    drop(e);
    let e = Engine::open(&dir, &KEY, UID, vault_gen).unwrap();
    assert_eq!(e.range(&conv), None);
    assert!(files(&dir).is_empty());
    // An aborted commit (the vault write failed) leaves no files behind.
    let mut e = e;
    let mut g = vault_gen;
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 10, true))]);
    let before = files(&dir);
    let p = e.prepare(vec![Change::Ingest(page(&conv, 11, 20, false))]).unwrap().unwrap();
    e.abort(p);
    assert_eq!(files(&dir), before);
    remove_dir(&dir).unwrap();
}

#[test]
fn deletes_edits_exploding_and_retention() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    let mut first = page(&conv, 1, 20, true);
    // 5: Bob's. 6: exploding. 7: failed to verify.
    first.items[4] = text(5, BOB, "bob says zebracanary");
    first.items[5].explode = Some(chat::Explode {
        lifetime: 60,
        generation: 1,
        etime: 1,
    });
    first.items[6].msg = Err("bad signature".into());
    commit(&mut e, &mut g, vec![Change::Ingest(first)]);
    let t = texts(&mut e, &conv);
    assert_eq!(t[&6], "<exploding>");
    assert_eq!(t[&7], "<failed>");
    let recs = e.read(&conv, 6, 7);
    assert!(recs.iter().all(|r| r.message().is_none() && r.needs_fetch(0)));
    assert!(!recs[0].needs_fetch(chat::SHOW_EXPLOSION_MS + 2), "ash lines go after a week");
    // A later failure does not replace a verified message.
    let mut again = page(&conv, 3, 3, false);
    again.items[0].msg = Err("transient".into());
    commit(&mut e, &mut g, vec![Change::Ingest(again)]);
    assert!(texts(&mut e, &conv)[&3].starts_with("message number 3"));
    // Pushed: an edit of 1, a reaction to 2, Bob's delete of Alice's 3 (refused, linked), Alice's
    // delete of 4 (applied), Bob's delete of his 5 (applied), an exploding reaction to 8.
    let mut reaction = msg(26, ALICE, Body::Reaction { target: 8, emoji: ":fire:".into() });
    reaction.explode = Some(chat::Explode { lifetime: 60, generation: 1, etime: i64::MAX });
    let push = Ingest {
        conv: conv.to_vec(),
        items: vec![
            msg(21, ALICE, Body::Edit { target: 1, body: "edited".into() }),
            msg(22, BOB, Body::Reaction { target: 2, emoji: ":+1:".into() }),
            msg(23, BOB, Body::Delete { targets: vec![3] }),
            msg(24, ALICE, Body::Delete { targets: vec![4] }),
            msg(25, BOB, Body::Delete { targets: vec![5] }),
            reaction,
        ],
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(push)]);
    assert_eq!(e.range(&conv), Some((1, 26, true)));
    let t = texts(&mut e, &conv);
    assert!(t[&3].starts_with("message number 3"));
    assert_eq!(t[&4], "<deleted>");
    assert_eq!(t[&5], "<deleted>");
    assert_eq!(t[&26], "<exploding>");
    // The edit replaced the text (the original words do not stay in the chunk).
    assert_eq!(t[&1], "edited");
    let supers = |e: &mut Engine, id: u64| e.read(&conv, id, id)[0].supers.clone();
    assert_eq!(supers(&mut e, 1), vec![21]);
    assert_eq!(supers(&mut e, 2), vec![22]);
    assert_eq!(supers(&mut e, 3), vec![23]);
    assert_eq!(supers(&mut e, 8), Vec::<u64>::new());
    assert!(!grep(&dir, b"zebracanary"));
    // An admin's delete of another's message applies.
    let admin_del = Ingest {
        conv: conv.to_vec(),
        items: vec![msg(27, BOB, Body::Delete { targets: vec![9] })],
        admin: BTreeSet::from([27]),
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(admin_del)]);
    assert_eq!(texts(&mut e, &conv)[&9], "<deleted>");
    // A pushed message after a gap does not join the range (but deletes still purge).
    let gap = Ingest {
        conv: conv.to_vec(),
        items: vec![msg(40, ALICE, Body::Delete { targets: vec![10] })],
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(gap)]);
    assert_eq!(e.range(&conv), Some((1, 27, true)));
    assert_eq!(texts(&mut e, &conv)[&10], "<deleted>");
    // History delete by an admin (only): everything below 13 but bookkeeping goes.
    let delh = |id: u64, admin: bool| Ingest {
        conv: conv.to_vec(),
        items: vec![msg(id, BOB, Body::DeleteHistory { upto: 13 })],
        covered: Some((id, id, false)),
        admin: if admin { BTreeSet::from([id]) } else { BTreeSet::new() },
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(delh(28, false))]);
    assert!(texts(&mut e, &conv)[&12].starts_with("message number"));
    commit(&mut e, &mut g, vec![Change::Ingest(delh(29, true))]);
    let t = texts(&mut e, &conv);
    assert!((1..13).filter(|i| ![6, 7].contains(i)).all(|i| t[&i] == "<deleted>" || i == 4 || i == 5 || i == 9 || i == 10));
    assert!(t[&1] == "<deleted>" && t[&12] == "<deleted>" && t[&13].starts_with("message number"));
    // Retention: the expunge mark and an expire-after age.
    let cut = 1_700_000_000_000 + 16 * 1000;
    commit(&mut e, &mut g, vec![Change::Purge { conv: conv.to_vec(), upto: 15, before_ms: Some(cut) }]);
    let t = texts(&mut e, &conv);
    assert_eq!((t[&14].as_str(), t[&15].as_str()), ("<deleted>", "<deleted>"));
    assert!(t[&16].starts_with("message number"));
    // Older pages stored later are purged below the marks too.
    drop(e);
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 20, true))]);
    assert_eq!(texts(&mut e, &conv)[&14], "<deleted>");
    // Forgetting conversations.
    let other = [2u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&other, 1, 5, true))]);
    commit(&mut e, &mut g, vec![Change::Retain(BTreeSet::from([other.to_vec()]))]);
    assert_eq!(e.range(&conv), None);
    commit(&mut e, &mut g, vec![Change::Drop(other.to_vec())]);
    assert_eq!(e.status(), Status { bytes: e.manifest_size, cap: DEFAULT_CAP, ..Default::default() });
    assert_eq!(files(&dir), vec![MANIFEST.to_string()]);
    remove_dir(&dir).unwrap();
}

#[test]
fn ranges_merge_extend_and_restart() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 500, 600, false))]);
    // An older adjacent page extends it down; an older page with a gap is not stored.
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 400, 499, false))]);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 100, 200, false))]);
    assert_eq!(e.range(&conv), Some((400, 600, false)));
    // A reaction stored before its (older) target: attached when the target is stored.
    let r = Ingest {
        conv: conv.to_vec(),
        items: vec![msg(601, BOB, Body::Reaction { target: 300, emoji: ":)".into() })],
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(r)]);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 399, true))]);
    assert_eq!(e.range(&conv), Some((1, 601, true)));
    assert_eq!(e.read(&conv, 300, 300)[0].supers, vec![601]);
    // A newer page after a gap starts the range over.
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 900, 1000, false))]);
    assert_eq!(e.range(&conv), Some((900, 1000, false)));
    assert_eq!(texts(&mut e, &conv).len(), 101);
    remove_dir(&dir).unwrap();
}

#[test]
fn eviction_keeps_recent_tails_and_frequent_history() {
    let dir = tmpdir();
    let mut g = 0;
    // Room for about 20 chunks of 256 small messages.
    let probe = {
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        commit(&mut e, &mut g, vec![Change::Ingest(page(&[9; 32], 0, 255, true))]);
        e.m.convs.values().next().unwrap().chunks[&0].size
    };
    remove_dir(&dir).unwrap();
    let mut g = 0;
    let cap = probe * 20;
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, cap).unwrap();
    let (daily, old) = ([1u8; 32], [2u8; 32]);
    // 10 chunks each.
    commit(&mut e, &mut g, vec![Change::Ingest(page(&daily, 0, 2559, true))]);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&old, 0, 2559, true))]);
    for _ in 0..5 {
        e.touch(&daily, chat::now_ms());
    }
    e.touch(&old, chat::now_ms());
    // A third conversation's history arrives: the cap is passed.
    let big = [3u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&big, 0, 2559, true))]);
    let s = e.status();
    assert!(s.bytes <= cap / 100 * LOW_WATER_PERCENT, "{} > {}", s.bytes, cap);
    let chunks = |e: &Engine, c: &[u8]| e.m.convs.get(&hex::encode(c)).map_or(0, |e| e.chunks.len()) as u64;
    // Every conversation keeps its newest chunks; the frequently used one keeps the most.
    for c in [&daily, &old, &big] {
        assert!(chunks(&e, c) >= PROTECTED_BLOCKS, "{}", chunks(&e, c));
        let (lo, hi, _) = e.range(c).unwrap();
        assert_eq!(hi, 2559);
        assert_eq!(lo % BLOCK, 0, "evicted from the bottom");
    }
    assert!(chunks(&e, &daily) > chunks(&e, &old), "{} {}", chunks(&e, &daily), chunks(&e, &old));
    assert!(e.m.l > 0.0);
    let on_disk: u64 = files(&dir).iter().map(|f| std::fs::metadata(dir.join(f)).unwrap().len()).sum();
    assert_eq!(e.status().bytes, on_disk);
    // Protected tails alone over the cap: whole conversations go, least recently used first.
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, probe * 6).unwrap();
    commit(&mut e, &mut g, vec![Change::Ingest(page(&[4; 32], 2560, 2600, false))]);
    assert!(e.status().bytes <= probe * 6);
    assert!(e.range(&[4; 32]).is_some(), "the newest conversation stays");
    remove_dir(&dir).unwrap();
}

/// What the search across all conversations fetches is stored only into free space: it never
/// evicts and never makes the cache full.
#[test]
fn search_pages_fill_free_space_only() {
    let dir = tmpdir();
    let probe = {
        let mut g = 0;
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        commit(&mut e, &mut g, vec![Change::Ingest(page(&[9; 32], 0, 255, true))]);
        e.m.convs.values().next().unwrap().chunks[&0].size
    };
    remove_dir(&dir).unwrap();
    let mut g = 0;
    let cap = probe * 12;
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, cap).unwrap();
    let quiet = |e: &mut Engine, g: &mut u64, c: Change| {
        if let Some(p) = e.prepare_with(vec![c], false).unwrap() {
            *g = p.generation();
            e.finish(p).unwrap();
        }
    };
    let daily = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&daily, 0, 2047, true))]);
    let used = e.status().bytes;
    // Room left: a search page is stored.
    let other = [2u8; 32];
    quiet(&mut e, &mut g, Change::Ingest(page(&other, 1000, 1255, false)));
    assert_eq!(e.range(&other), Some((1000, 1255, false)));
    // More than fits: not stored, nothing evicted, not full.
    quiet(&mut e, &mut g, Change::Ingest(page(&other, 0, 999, false)));
    assert_eq!(e.range(&other), Some((1000, 1255, false)));
    assert_eq!(e.range(&daily), Some((0, 2047, true)));
    let s = e.status();
    assert!(s.bytes <= cap && s.bytes > used && s.full_since.is_none(), "{s:?}");
    assert!(files(&dir).len() as u64 <= 12, "the refused chunks were removed");
    // A page that does not fit still applies what it changes in the cache: a delete and an
    // edit of cached messages (the new history itself is not stored).
    let mut newer = page(&other, 1256, 2400, false);
    newer.items.pop();
    newer.items.pop();
    newer.items.push(msg(2399, ALICE, Body::Delete { targets: vec![1100] }));
    newer.items.push(edit(2400, ALICE, 1200, "edited words"));
    quiet(&mut e, &mut g, Change::Ingest(newer));
    assert_eq!(e.range(&other), Some((1000, 1255, false)));
    assert!(!plain_has(&e, &other, "message number 1100 "), "the deleted text left the cache");
    assert!(!plain_has(&e, &other, "message number 1200 "), "the edited-away text left the cache");
    assert_eq!(shown(&mut e, &other, 1200).0, "edited words");
    assert!(e.status().full_since.is_none());
    // Such a page never grows the cache: an edit to a longer text leaves a stub (fetched
    // again when shown), the edited-away words gone all the same.
    let used = e.status().bytes;
    let mut longer = page(&other, 1256, 2400, false);
    longer.items.pop();
    let long = "a much longer text ".repeat(400);
    longer.items.push(edit(2400, ALICE, 1210, &long));
    quiet(&mut e, &mut g, Change::Ingest(longer));
    assert!(!plain_has(&e, &other, "message number 1210 "));
    assert!(!plain_has(&e, &other, "a much longer text"));
    assert!(e.read(&other, 1210, 1210)[0].needs_fetch(0), "a stub");
    assert!(e.status().bytes <= used.max(cap), "{} > {used}", e.status().bytes);
    // The same pages stored normally evict (and the cache is full).
    commit(&mut e, &mut g, vec![Change::Ingest(page(&other, 0, 999, false))]);
    assert_eq!(e.range(&other).map(|r| r.1), Some(1255));
    assert!(e.status().full_since.is_some());
    // Retention purges apply in a store without eviction too.
    quiet(&mut e, &mut g, Change::Purge { conv: other.to_vec(), upto: 1050, before_ms: None });
    assert!(!plain_has(&e, &other, "message number 1010 "));
    remove_dir(&dir).unwrap();
}

#[test]
fn a_stubbed_edit_keeps_what_its_refetch_must_match() {
    // A stripped edit whose text comes again in a store that may not grow the cache: it
    // stays stripped (target, sender and header hash kept), not an unknown stub.
    let rec = || Record::from_item(&edit(50, ALICE, 40, "the new words"));
    let full = rec();
    let mut stripped = rec();
    assert!(stripped.strip());
    let mut r = rec();
    r.fit(&stripped.encoded(), false);
    assert_eq!(r.stripped_edit(), Some((40, ALICE.to_string(), [50; 32])));
    assert!(!r.needs_fetch(0));
    // Any change, when stores must not change sizes at all.
    let mut r = rec();
    r.add_super(60);
    r.fit(&full.encoded(), true);
    assert_eq!(r.stripped_edit(), Some((40, ALICE.to_string(), [50; 32])));
    let mut same = rec();
    same.fit(&full.encoded(), true);
    assert_eq!(same.stripped_edit(), None, "unchanged: kept");
    // Other messages become stubs fetched again.
    let mut t = Record::from_item(&text(40, ALICE, "a longer text than before"));
    t.fit(&Record::from_item(&text(40, ALICE, "short")).encoded(), false);
    assert!(t.needs_fetch(0));
}

#[test]
fn sanitizing_stores_bound_the_compressed_size() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 0, 511, true))]);
    let cap = e.status().bytes;
    e.set_cap(cap);
    // Edits of every cached message to texts a little shorter but that do not compress: no
    // record grows, the chunks do.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise = |n: usize| -> String {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                char::from(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[(seed % 62) as usize])
            })
            .collect()
    };
    let items: Vec<Item> = (0..512u64)
        .map(|t| edit(1000 + t, ALICE, t, &noise(format!("message number {t} zebracanary").len() - 8)))
        .collect();
    let p = e
        .prepare_with(
            vec![Change::Ingest(Ingest {
                conv: conv.to_vec(),
                items,
                covered: Some((1000, 1511, false)),
                ..Default::default()
            })],
            false,
        )
        .unwrap()
        .expect("the edited-away texts go");
    g = p.generation();
    e.finish(p).unwrap();
    assert!(e.status().bytes <= cap, "{} > {cap}", e.status().bytes);
    assert_eq!(e.range(&conv), Some((0, 511, true)));
    assert!(!plain_has(&e, &conv, "zebracanary"), "the edited-away texts left the cache");
    assert!(e.read(&conv, 0, 511).iter().all(|r| r.needs_fetch(0)), "stubs");
    let _ = g;
    remove_dir(&dir).unwrap();
}

/// Whether any decrypted chunk of `conv` contains `needle`.
fn plain_has(e: &Engine, conv: &[u8], needle: &str) -> bool {
    let Some((lo, hi, _)) = e.range(conv) else { return false };
    e.jobs(conv, lo, hi).iter().any(|j| {
        let p = j.plaintext().unwrap();
        p.windows(needle.len()).any(|w| w == needle.as_bytes())
    })
}

#[test]
fn purges_reach_chunks_written_in_the_same_change() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    // A first page with retention, and one whose own history delete covers it.
    commit(&mut e, &mut g, vec![
        Change::Ingest(page(&conv, 1, 20, true)),
        Change::Purge { conv: conv.to_vec(), upto: 5, before_ms: None },
    ]);
    let t = texts(&mut e, &conv);
    assert!((1..5).all(|i| t[&i] == "<deleted>") && t[&5].starts_with("message"));
    let conv2 = [2u8; 32];
    let mut first = page(&conv2, 1, 300, true);
    first.items[299] = msg(300, BOB, Body::DeleteHistory { upto: 290 });
    first.admin = BTreeSet::from([300]);
    commit(&mut e, &mut g, vec![Change::Ingest(first)]);
    let t = texts(&mut e, &conv2);
    assert!((1..290).all(|i| t[&i] == "<deleted>"), "both blocks purged");
    assert!(!plain_has(&e, &conv2, "message number 7 "));
    assert!(!plain_has(&e, &conv2, "message number 289 "));
    assert!(plain_has(&e, &conv2, "message number 290 "));
    remove_dir(&dir).unwrap();
}

#[test]
fn known_changes_survive_refetches_and_apply_to_late_targets() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    // Cached: 11..30. Below the range: Alice's 5 is edited (then reacted to by Bob), her 6
    // deleted, and Bob tries to edit her 7.
    let mut newer = page(&conv, 11, 30, false);
    newer.items[14] = msg(25, ALICE, Body::Edit { target: 5, body: "late edit".into() });
    newer.items[15] = msg(26, ALICE, Body::Delete { targets: vec![6] });
    newer.items[16] = msg(27, BOB, Body::Reaction { target: 5, emoji: ":+1:".into() });
    newer.items[17] = msg(28, BOB, Body::Edit { target: 7, body: "forged".into() });
    commit(&mut e, &mut g, vec![Change::Ingest(newer)]);
    let known = e.known_below(&conv, &BTreeSet::from([5, 6, 7, 8]));
    assert_eq!(known.purge_below, 0);
    assert_eq!(known.supers.iter().map(|r| r.id).collect::<Vec<_>>(), vec![25, 26, 27, 28]);
    assert_eq!(known.deleted.keys().copied().collect::<Vec<_>>(), vec![6]);
    // The older page arrives with the originals.
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 10, true))]);
    let t = texts(&mut e, &conv);
    assert_eq!(t[&5], "late edit");
    assert_eq!(t[&6], "<deleted>");
    assert!(t[&7].starts_with("message number 7 "));
    assert!(!plain_has(&e, &conv, "message number 5 ") && !plain_has(&e, &conv, "message number 6 "));
    // In the range: an edit then a later reaction, a delete; then the originals come again.
    let push = Ingest {
        conv: conv.to_vec(),
        items: vec![
            msg(31, ALICE, Body::Edit { target: 12, body: "edited 12".into() }),
            msg(32, BOB, Body::Reaction { target: 12, emoji: ":fire:".into() }),
            msg(33, ALICE, Body::Delete { targets: vec![13] }),
        ],
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(push)]);
    // An older edit seen later does not replace the newer one.
    let mut again = page(&conv, 1, 30, true);
    again.items[11] = text(12, ALICE, "message number 12 original");
    commit(&mut e, &mut g, vec![Change::Ingest(again)]);
    let t = texts(&mut e, &conv);
    assert_eq!((t[&5].as_str(), t[&6].as_str()), ("late edit", "<deleted>"));
    assert_eq!((t[&12].as_str(), t[&13].as_str()), ("edited 12", "<deleted>"));
    for w in ["message number 5 ", "message number 6 ", "message number 12 ", "message number 13 "] {
        assert!(!plain_has(&e, &conv, w), "{w}");
    }
    remove_dir(&dir).unwrap();
}

#[test]
fn deletes_are_remembered_through_eviction_and_outside_the_range() {
    let dir = tmpdir();
    let probe = {
        let mut g = 0;
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        commit(&mut e, &mut g, vec![Change::Ingest(page(&[9; 32], 0, 255, true))]);
        e.m.convs.values().next().unwrap().chunks[&0].size
    };
    remove_dir(&dir).unwrap();
    let mut g = 0;
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, probe * 12).unwrap();
    let conv = [1u8; 32];
    // Cached: 1..1500; Alice deletes her 5 (with 300), and (outside the range) her 3000.
    let mut first = page(&conv, 1, 1500, true);
    first.items[299] = msg(300, ALICE, Body::Delete { targets: vec![5, 3000] });
    commit(&mut e, &mut g, vec![Change::Ingest(first)]);
    assert_eq!(texts(&mut e, &conv)[&5], "<deleted>");
    // Other history pushes the old chunks (the delete's too) out.
    let other = [2u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&other, 1800, 2000, false))]);
    for _ in 0..20 {
        e.touch(&other, chat::now_ms());
    }
    commit(&mut e, &mut g, vec![Change::Ingest(page(&other, 1, 1799, true))]);
    let (lo, _, _) = e.range(&conv).unwrap();
    assert!(lo > 300, "the target's and the delete's chunks evicted");
    let ids = BTreeSet::from([5, 3000]);
    let k = e.known_deletes(&conv, &ids);
    assert_eq!(k.deleted.keys().copied().collect::<Vec<_>>(), vec![5, 3000]);
    assert!(k.deleted[&5].removes(ALICE) && !k.deleted[&5].removes(BOB));
    // The original comes again (the server replays it), now with room: stored deleted.
    e.cap = u64::MAX;
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, lo - 1, true))]);
    assert_eq!(texts(&mut e, &conv)[&5], "<deleted>");
    assert!(!plain_has(&e, &conv, "message number 5 "));
    // Forgotten with the conversation.
    commit(&mut e, &mut g, vec![Change::Drop(conv.to_vec())]);
    assert!(e.known_deletes(&conv, &ids).deleted.is_empty());
    remove_dir(&dir).unwrap();
}

#[test]
fn false_delete_claims_never_hide_the_authors() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    // Cached: 100..200 (Alice's). Bob claims to delete Alice's 150 (refused: known) and her 5
    // (not cached: kept as a claim); then Alice deletes her 5.
    let mut p = page(&conv, 100, 200, false);
    p.items[100] = msg(200, BOB, Body::Delete { targets: vec![150, 5] });
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    let k = e.known_deletes(&conv, &BTreeSet::from([5, 150]));
    assert!(!k.deleted.contains_key(&150), "a refused claim on a known message is not kept");
    assert!(!k.deleted[&5].removes(ALICE));
    let push = Ingest {
        conv: conv.to_vec(),
        items: vec![msg(201, ALICE, Body::Delete { targets: vec![5] })],
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(push)]);
    assert!(e.known_deletes(&conv, &BTreeSet::from([5])).deleted[&5].removes(ALICE));
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 99, true))]);
    let t = texts(&mut e, &conv);
    assert_eq!(t[&5], "<deleted>");
    assert!(t[&150].starts_with("message number 150"));
    remove_dir(&dir).unwrap();
}

#[test]
fn too_many_tombstones_raise_a_floor() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    // An admin deletes more targets than are kept: the oldest go, and nothing below them is
    // stored again.
    let n = MAX_TOMBSTONES as u64 + 10;
    let mut p = page(&conv, 21, 30, false);
    p.items[9] = msg(30, BOB, Body::Delete { targets: (1..=n).collect() });
    p.admin = BTreeSet::from([30]);
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    assert_eq!(e.manifest().kept[&hex::encode(conv)].floor, 11);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 20, true))]);
    let (lo, _, _) = e.range(&conv).unwrap();
    assert!(lo >= 11, "{lo}");
    let t = texts(&mut e, &conv);
    assert!(!t.contains_key(&5));
    assert!((11..=20).all(|i| t[&i] == "<deleted>"));
    // Too many claimants on one unknown target: the floor rises above it.
    let claims: Vec<Item> = (0..=MAX_CLAIMS as u64)
        .map(|i| {
            let mut m = msg(300_000 + i, BOB, Body::Delete { targets: vec![250_000] });
            if let Ok(x) = &mut m.msg {
                x.sender_uid = format!("{:032x}", i + 1);
            }
            m
        })
        .collect();
    commit(&mut e, &mut g, vec![Change::Ingest(Ingest { conv: conv.to_vec(), items: claims, ..Default::default() })]);
    assert_eq!(e.manifest().kept[&hex::encode(conv)].floor, 250_001);
    remove_dir(&dir).unwrap();
}

#[test]
fn whole_conversation_eviction_keeps_purge_marks() {
    let dir = tmpdir();
    let probe = {
        let mut g = 0;
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        commit(&mut e, &mut g, vec![Change::Ingest(page(&[9; 32], 0, 255, true))]);
        e.m.convs.values().next().unwrap().chunks[&0].size
    };
    remove_dir(&dir).unwrap();
    let mut g = 0;
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, probe * 3).unwrap();
    let conv = [1u8; 32];
    let mut p = page(&conv, 1, 100, true);
    p.items[99] = msg(100, BOB, Body::DeleteHistory { upto: 50 });
    p.admin = BTreeSet::from([100]);
    commit(&mut e, &mut g, vec![Change::Ingest(p), Change::Purge { conv: conv.to_vec(), upto: 30, before_ms: None }]);
    assert_eq!(texts(&mut e, &conv)[&49], "<deleted>");
    // Others' history evicts the whole conversation.
    e.touch(&conv, 0);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&[2; 32], 1, 1000, true))]);
    assert!(e.range(&conv).is_none(), "evicted");
    assert_eq!(e.known_deletes(&conv, &BTreeSet::new()).purge_below, 50);
    // Fetched again (a server replaying what was deleted): stored purged.
    e.cap = u64::MAX;
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 99, true))]);
    let t = texts(&mut e, &conv);
    assert!((1..50).all(|i| t[&i] == "<deleted>") && t[&50].starts_with("message number 50"));
    assert!(!plain_has(&e, &conv, "message number 7 "));
    // Evicted again, a history delete (by an admin only) arrives while nothing is cached.
    e.cap = probe * 3;
    e.touch(&conv, 0);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&[3; 32], 1, 1000, true))]);
    assert!(e.range(&conv).is_none(), "evicted again");
    let delh = |id: u64, upto: u64, admin: bool| Ingest {
        conv: conv.to_vec(),
        items: vec![msg(id, BOB, Body::DeleteHistory { upto })],
        admin: if admin { BTreeSet::from([id]) } else { BTreeSet::new() },
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(delh(5000, 4000, false))]);
    assert_eq!(e.known_deletes(&conv, &BTreeSet::new()).purge_below, 50);
    commit(&mut e, &mut g, vec![Change::Ingest(delh(5001, 80, true))]);
    assert_eq!(e.known_deletes(&conv, &BTreeSet::new()).purge_below, 80);
    e.cap = u64::MAX;
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 99, true))]);
    let t = texts(&mut e, &conv);
    assert!((1..80).all(|i| t[&i] == "<deleted>") && t[&80].starts_with("message number 80"));
    // Leaving forgets it.
    commit(&mut e, &mut g, vec![Change::Drop(conv.to_vec())]);
    assert_eq!(e.known_deletes(&conv, &BTreeSet::new()).purge_below, 0);
    remove_dir(&dir).unwrap();
}

#[test]
fn first_deletes_after_eviction_are_kept() {
    let dir = tmpdir();
    let probe = {
        let mut g = 0;
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        commit(&mut e, &mut g, vec![Change::Ingest(page(&[9; 32], 0, 255, true))]);
        e.m.convs.values().next().unwrap().chunks[&0].size
    };
    remove_dir(&dir).unwrap();
    let mut g = 0;
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, probe * 3).unwrap();
    let conv = [4u8; 32];
    // Cached with no deletes or retention ever seen.
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 100, true))]);
    e.touch(&conv, 0);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&[2; 32], 1, 1000, true))]);
    assert!(e.range(&conv).is_none(), "evicted");
    // Its first delete and history delete arrive while nothing of it is cached.
    let mut admin = Ingest {
        conv: conv.to_vec(),
        items: vec![msg(200, ALICE, Body::Delete { targets: vec![70] }), msg(201, BOB, Body::DeleteHistory { upto: 20 })],
        ..Default::default()
    };
    admin.admin = BTreeSet::from([201]);
    commit(&mut e, &mut g, vec![Change::Ingest(admin)]);
    assert_eq!(e.known_deletes(&conv, &BTreeSet::new()).purge_below, 20);
    e.cap = u64::MAX;
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 100, true))]);
    let t = texts(&mut e, &conv);
    assert!((1..20).all(|i| t[&i] == "<deleted>") && t[&20].starts_with("message number 20"));
    assert_eq!(t[&70], "<deleted>");
    assert!(!plain_has(&e, &conv, "message number 70 "));
    remove_dir(&dir).unwrap();
}

/// A live check (`docs/MANUAL-TESTING.md`): open the cache of the vault `KB_VAULT`
/// (`KB_VAULT_PASSWORD`), decrypt every chunk and require that `KB_NEEDLE` is in none of them
/// and `KB_PRESENT` (if set) is in one.
#[test]
#[ignore]
fn live_cache_plaintext() {
    let path = PathBuf::from(std::env::var("KB_VAULT").unwrap());
    let pw = std::env::var("KB_VAULT_PASSWORD").unwrap();
    let needle = std::env::var("KB_NEEDLE").unwrap();
    let present = std::env::var("KB_PRESENT").ok();
    let (_v, st) = crate::vault::Vault::open(&path, &pw).unwrap();
    let key: [u8; 32] = hex::decode(st.cache.key.expose()).unwrap().try_into().unwrap();
    let e = Engine::open(&dir_for(&path), &key, &st.uid, st.cache.generation).unwrap();
    let (mut chunks, mut found) = (0, false);
    for (conv, c) in &e.manifest().convs {
        let conv = hex::decode(conv).unwrap();
        for job in e.jobs(&conv, c.lo, c.hi) {
            let plain = job.plaintext().unwrap();
            chunks += 1;
            let has = |w: &str| plain.windows(w.len()).any(|x| x == w.as_bytes());
            assert!(!has(&needle), "the needle is in a chunk");
            found |= present.as_deref().is_some_and(has);
        }
    }
    println!("{chunks} chunks decrypted; needle absent; present word found: {found}");
    assert!(chunks > 0);
    assert!(present.is_none() || found);
}

/// The texts of every decrypted chunk of `conv` that contain `needle`, counted.
fn plain_count(e: &Engine, conv: &[u8], needle: &str) -> usize {
    let Some((lo, hi, _)) = e.range(conv) else { return 0 };
    e.jobs(conv, lo, hi)
        .iter()
        .map(|j| {
            let p = j.plaintext().unwrap();
            p.windows(needle.len()).filter(|w| *w == needle.as_bytes()).count()
        })
        .sum()
}

fn push(conv: &[u8], items: Vec<Item>) -> Change {
    Change::Ingest(Ingest {
        conv: conv.to_vec(),
        items,
        ..Default::default()
    })
}

fn edit(id: u64, sender: &str, target: u64, t: &str) -> Item {
    msg(id, sender, Body::Edit { target, body: t.into() })
}

/// What message `id` shows, rendered from the cached records as the client reads them.
fn shown(e: &mut Engine, conv: &[u8], id: u64) -> (String, bool) {
    let (lo, hi, _) = e.range(conv).unwrap();
    let items = into_items(e.read(conv, lo, hi));
    let s = chat::render(&items, None, &std::collections::HashMap::new());
    let m = s.iter().find(|m| m.id == id).unwrap();
    (m.text.clone().unwrap_or_default(), m.edited)
}

fn stripped(e: &mut Engine, conv: &[u8], id: u64) -> bool {
    e.read(conv, id, id)[0].stripped
}

#[test]
fn edited_away_text_leaves_the_cache() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 20, true))]);
    // Two successive edits of 5 (two commits), Bob's forged edit of it, and two edits of 6 in
    // one commit.
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(21, ALICE, 5, "first edit alpha")])]);
    assert_eq!(plain_count(&e, &conv, "first edit alpha"), 1, "held by the target only");
    assert!(stripped(&mut e, &conv, 21));
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(22, ALICE, 5, "second edit bravo")])]);
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(23, BOB, 5, "forged edit charlie")])]);
    commit(&mut e, &mut g, vec![push(&conv, vec![
        edit(24, ALICE, 6, "six first delta"),
        edit(25, ALICE, 6, "six second echo"),
    ])]);
    for gone in ["first edit alpha", "forged edit charlie", "six first delta", "message number 5 ", "message number 6 "] {
        assert_eq!(plain_count(&e, &conv, gone), 0, "{gone}");
    }
    assert_eq!(plain_count(&e, &conv, "second edit bravo"), 1);
    assert_eq!(plain_count(&e, &conv, "six second echo"), 1);
    assert!([21, 22, 23, 24, 25].iter().all(|i| stripped(&mut e, &conv, *i)));
    // Shown as before: the newest edit's text, edited; the forged edit is still flagged.
    assert_eq!(shown(&mut e, &conv, 5), ("second edit bravo".into(), true));
    assert_eq!(shown(&mut e, &conv, 6), ("six second echo".into(), true));
    let items = into_items(e.read(&conv, 1, 25));
    let s = chat::render(&items, None, &std::collections::HashMap::new());
    assert!(s.iter().find(|m| m.id == 5).unwrap().warnings.iter().any(|w| w.contains("unauthorized edit")));
    // Refetched (the server's copies hold the original and every edit's text): stripped again.
    let mut again = page(&conv, 1, 25, true);
    again.items[20] = edit(21, ALICE, 5, "first edit alpha");
    again.items[21] = edit(22, ALICE, 5, "second edit bravo");
    again.items[22] = edit(23, BOB, 5, "forged edit charlie");
    again.items[23] = edit(24, ALICE, 6, "six first delta");
    again.items[24] = edit(25, ALICE, 6, "six second echo");
    commit(&mut e, &mut g, vec![Change::Ingest(again)]);
    for gone in ["first edit alpha", "forged edit charlie", "six first delta", "message number 5 ", "message number 6 "] {
        assert_eq!(plain_count(&e, &conv, gone), 0, "{gone}");
    }
    assert_eq!(plain_count(&e, &conv, "second edit bravo"), 1);
    assert_eq!(shown(&mut e, &conv, 5), ("second edit bravo".into(), true));
    // An attachment's caption: edited in place.
    let att = |title: &str| {
        Body::Attachment(Box::new(crate::attachments::Attachment {
            object: crate::attachments::Asset {
                title: title.into(),
                filename: "photo.jpg".into(),
                ..Default::default()
            },
            previews: vec![],
            preview: None,
            uploaded: false,
        }))
    };
    commit(&mut e, &mut g, vec![push(&conv, vec![msg(26, ALICE, att("caption foxtrot"))])]);
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(27, ALICE, 26, "caption golf")])]);
    assert_eq!(plain_count(&e, &conv, "caption foxtrot"), 0);
    assert_eq!(plain_count(&e, &conv, "caption golf"), 1);
    assert!(shown(&mut e, &conv, 26).0.contains("caption golf"));
    remove_dir(&dir).unwrap();
}

#[test]
fn edits_before_their_target_keep_only_what_is_needed() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    // Cached: 11..30, with an edit of 5 (below the range) and Bob's edit of Alice's 7.
    let mut newer = page(&conv, 11, 30, false);
    newer.items[14] = edit(25, ALICE, 5, "early edit hotel");
    newer.items[15] = edit(26, BOB, 7, "bob edit india");
    commit(&mut e, &mut g, vec![Change::Ingest(newer)]);
    // Needed to show 5 when it is fetched: kept (whose 7 is, is not known yet).
    assert_eq!(plain_count(&e, &conv, "early edit hotel"), 1);
    assert_eq!(plain_count(&e, &conv, "bob edit india"), 1);
    // A newer edit of 5: the older one's text goes.
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(31, ALICE, 5, "later edit juliet")])]);
    assert_eq!(plain_count(&e, &conv, "early edit hotel"), 0);
    assert_eq!(plain_count(&e, &conv, "later edit juliet"), 1);
    // A server page of 5 is rendered with the cached edits: the newest applies.
    let known = e.known_below(&conv, &BTreeSet::from([5]));
    let mut items = into_items(known.supers);
    assert_eq!(items.iter().map(|i| i.id).collect::<Vec<_>>(), vec![31], "stripped edits are left out");
    items.push(text(5, ALICE, "message number 5 original"));
    let s = chat::render(&items, None, &std::collections::HashMap::new());
    assert_eq!(s.iter().find(|m| m.id == 5).unwrap().text.as_deref(), Ok("later edit juliet"));
    // Refetched with the server's full copies: the older one is stripped again.
    let mut again = page(&conv, 11, 31, false);
    again.items[14] = edit(25, ALICE, 5, "early edit hotel");
    again.items[15] = edit(26, BOB, 7, "bob edit india");
    again.items[20] = edit(31, ALICE, 5, "later edit juliet");
    commit(&mut e, &mut g, vec![Change::Ingest(again)]);
    assert_eq!(plain_count(&e, &conv, "early edit hotel"), 0);
    assert_eq!(plain_count(&e, &conv, "later edit juliet"), 1);
    // The targets arrive: 5 takes the newest edit's text, and no edit keeps any.
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 10, true))]);
    assert_eq!(texts(&mut e, &conv)[&5], "later edit juliet");
    assert_eq!(plain_count(&e, &conv, "later edit juliet"), 1);
    assert!(texts(&mut e, &conv)[&7].starts_with("message number 7 "));
    for gone in ["early edit hotel", "bob edit india", "message number 5 "] {
        assert_eq!(plain_count(&e, &conv, gone), 0, "{gone}");
    }
    assert!([25, 26, 31].iter().all(|i| stripped(&mut e, &conv, *i)));
    assert_eq!(shown(&mut e, &conv, 5), ("later edit juliet".into(), true));
    remove_dir(&dir).unwrap();
}

#[test]
fn deleting_an_edited_message_leaves_no_text() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 20, true))]);
    // 5 is edited twice and deleted (the delete names only 5, not its edits).
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(21, ALICE, 5, "kilo edit")])]);
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(22, ALICE, 5, "lima edit")])]);
    commit(&mut e, &mut g, vec![push(&conv, vec![msg(23, ALICE, Body::Delete { targets: vec![5] })])]);
    // Edits of a target below the range, then its delete (before the target arrives); and an
    // edit that arrives after the delete.
    let conv2 = [2u8; 32];
    let mut newer = page(&conv2, 11, 30, false);
    newer.items[14] = edit(25, ALICE, 5, "mike edit");
    newer.items[15] = msg(26, ALICE, Body::Delete { targets: vec![5] });
    commit(&mut e, &mut g, vec![Change::Ingest(newer)]);
    commit(&mut e, &mut g, vec![push(&conv2, vec![edit(31, ALICE, 5, "november edit")])]);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv2, 1, 10, true))]);
    for c in [&conv, &conv2] {
        for gone in ["kilo edit", "lima edit", "mike edit", "november edit", "message number 5 "] {
            assert_eq!(plain_count(&e, c, gone), 0, "{gone}");
        }
        assert_eq!(texts(&mut e, c)[&5], "<deleted>");
    }
    // A history delete takes the edits of what it purges too.
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(24, ALICE, 8, "oscar edit")])]);
    let h = Ingest {
        conv: conv.to_vec(),
        items: vec![msg(25, BOB, Body::DeleteHistory { upto: 10 })],
        admin: BTreeSet::from([25]),
        ..Default::default()
    };
    commit(&mut e, &mut g, vec![Change::Ingest(h)]);
    assert_eq!(plain_count(&e, &conv, "oscar edit"), 0);
    remove_dir(&dir).unwrap();
}

#[test]
fn evicted_targets_give_their_edits_text_back() {
    let dir = tmpdir();
    let probe = {
        let mut g = 0;
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        commit(&mut e, &mut g, vec![Change::Ingest(page(&[9; 32], 0, 255, true))]);
        e.m.convs.values().next().unwrap().chunks[&0].size
    };
    remove_dir(&dir).unwrap();
    let mut g = 0;
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, probe * 12).unwrap();
    let conv = [1u8; 32];
    // 5 edited twice; the edits are in the newest chunk.
    let mut first = page(&conv, 1, 1500, true);
    first.items[1400] = edit(1401, ALICE, 5, "papa edit");
    first.items[1401] = edit(1402, ALICE, 5, "quebec edit");
    commit(&mut e, &mut g, vec![Change::Ingest(first)]);
    assert_eq!(texts(&mut e, &conv)[&5], "quebec edit");
    assert_eq!(plain_count(&e, &conv, "quebec edit"), 1);
    assert!(stripped(&mut e, &conv, 1402));
    // Other history pushes 5's chunk out: its edit is needed again, with its text.
    let other = [2u8; 32];
    for _ in 0..20 {
        e.touch(&other, chat::now_ms());
    }
    commit(&mut e, &mut g, vec![Change::Ingest(page(&other, 1, 1799, true))]);
    let (lo, _, _) = e.range(&conv).unwrap();
    assert!(lo > 5, "the target's chunk evicted");
    assert!(!stripped(&mut e, &conv, 1402) && stripped(&mut e, &conv, 1401));
    assert_eq!(plain_count(&e, &conv, "quebec edit"), 1);
    assert_eq!(plain_count(&e, &conv, "papa edit"), 0);
    let mut items = into_items(e.known_below(&conv, &BTreeSet::from([5])).supers);
    items.push(text(5, ALICE, "message number 5 original"));
    let s = chat::render(&items, None, &std::collections::HashMap::new());
    assert_eq!(s.iter().find(|m| m.id == 5).unwrap().text.as_deref(), Ok("quebec edit"));
    // Fetched again from the server (with room now): applied, and stripped again.
    e.cap = u64::MAX;
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, lo - 1, true))]);
    assert_eq!(texts(&mut e, &conv)[&5], "quebec edit");
    assert!(stripped(&mut e, &conv, 1402));
    assert_eq!(plain_count(&e, &conv, "quebec edit"), 1);
    for gone in ["papa edit", "message number 5 "] {
        assert_eq!(plain_count(&e, &conv, gone), 0, "{gone}");
    }
    remove_dir(&dir).unwrap();
}

#[test]
fn deleting_the_applied_edit_alone_refetches_the_target() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 20, true))]);
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(21, ALICE, 5, "romeo edit")])]);
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(22, ALICE, 5, "sierra edit")])]);
    // Its sender deletes the second edit only: its text goes from the target, which is fetched
    // again (with its edits) when shown.
    commit(&mut e, &mut g, vec![push(&conv, vec![msg(23, ALICE, Body::Delete { targets: vec![22] })])]);
    assert_eq!(texts(&mut e, &conv)[&5], "<failed>");
    assert!(e.read(&conv, 5, 5)[0].needs_fetch(0));
    for gone in ["romeo edit", "sierra edit"] {
        assert_eq!(plain_count(&e, &conv, gone), 0, "{gone}");
    }
    remove_dir(&dir).unwrap();
}

#[test]
fn caches_of_an_older_format_are_deleted() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let conv = [1u8; 32];
    commit(&mut e, &mut g, vec![Change::Ingest(page(&conv, 1, 20, true))]);
    drop(e);
    let path = dir.join(MANIFEST);
    let mut data = std::fs::read(&path).unwrap();
    data[8] = 1;
    std::fs::write(&path, data).unwrap();
    let e = Engine::open(&dir, &KEY, UID, g).unwrap();
    assert_eq!(e.range(&conv), None);
    assert!(files(&dir).is_empty(), "{:?}", files(&dir));
    remove_dir(&dir).unwrap();
}

#[test]
fn links_dropped_at_the_cap_take_their_edits_text() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    e.max_pending = 2;
    let conv = [1u8; 32];
    // Cached: 11..40; edits of 1, 2 and 3 (below the range): the link of 1 is dropped.
    let mut p = page(&conv, 11, 40, false);
    p.items[10] = edit(21, ALICE, 1, "alfa pending edit");
    p.items[11] = edit(22, ALICE, 2, "bravo pending edit");
    p.items[12] = edit(23, ALICE, 3, "charlie pending edit");
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    assert_eq!(e.m.convs[&hex::encode(conv)].pending.keys().copied().collect::<Vec<_>>(), vec![2, 3]);
    assert_eq!(plain_count(&e, &conv, "alfa pending edit"), 0);
    assert_eq!(plain_count(&e, &conv, "bravo pending edit"), 1);
    assert_eq!(plain_count(&e, &conv, "charlie pending edit"), 1);
    // A newer edit of 1 later: its own text is needed; nothing brings the old one back.
    commit(&mut e, &mut g, vec![push(&conv, vec![edit(41, ALICE, 1, "delta pending edit")])]);
    assert_eq!(plain_count(&e, &conv, "alfa pending edit"), 0);
    remove_dir(&dir).unwrap();
}

#[test]
fn uploads_of_deleted_attachments_go_while_they_are_not_cached() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    let up = |id: u64, sender: &str| {
        msg(id, sender, Body::AttachmentUploaded {
            target: 5,
            attachment: Box::new(crate::attachments::Attachment {
                object: crate::attachments::Asset {
                    title: "caption zulu".into(),
                    filename: "secret-file.jpg".into(),
                    ..Default::default()
                },
                previews: vec![],
                preview: None,
                uploaded: true,
            }),
        })
    };
    // 5 is below the range. conv: the upload, then its delete; conv2: the delete first;
    // conv3: Bob's (false) delete claim leaves Alice's upload.
    let (conv, conv2, conv3) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let mut p = page(&conv, 11, 30, false);
    p.items[14] = up(25, ALICE);
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    assert_eq!(plain_count(&e, &conv, "secret-file.jpg"), 1);
    commit(&mut e, &mut g, vec![push(&conv, vec![msg(31, ALICE, Body::Delete { targets: vec![5] })])]);
    let mut p = page(&conv2, 11, 30, false);
    p.items[13] = msg(24, ALICE, Body::Delete { targets: vec![5] });
    p.items[14] = up(25, ALICE);
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    let mut p = page(&conv3, 11, 30, false);
    p.items[13] = msg(24, BOB, Body::Delete { targets: vec![5] });
    p.items[14] = up(25, ALICE);
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    for c in [&conv, &conv2] {
        for gone in ["caption zulu", "secret-file.jpg"] {
            assert_eq!(plain_count(&e, c, gone), 0, "{gone}");
        }
    }
    assert_eq!(plain_count(&e, &conv3, "secret-file.jpg"), 1);
    remove_dir(&dir).unwrap();
}

#[test]
fn texts_given_back_by_eviction_stay_under_the_cap() {
    let dir = tmpdir();
    let probe = {
        let mut g = 0;
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        commit(&mut e, &mut g, vec![Change::Ingest(page(&[9; 32], 0, 255, true))]);
        e.m.convs.values().next().unwrap().chunks[&0].size
    };
    remove_dir(&dir).unwrap();
    let mut g = 0;
    let cap = probe * 24;
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, cap).unwrap();
    // 2,560 messages; the 200 oldest are edited (by the newest ones) with long texts that do not
    // compress: evicting them gives the texts back to the newest chunk.
    let conv = [1u8; 32];
    let mut p = page(&conv, 0, 2559, true);
    for i in 0..200u64 {
        let long = hex::encode(random_bytes::<600>());
        p.items[(2300 + i) as usize] = edit(2300 + i, ALICE, 1 + i, &long);
    }
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    let target = cap / 100 * LOW_WATER_PERCENT;
    assert!(e.status().bytes <= target, "{} > {target}", e.status().bytes);
    let on_disk: u64 = files(&dir).iter().map(|f| std::fs::metadata(dir.join(f)).unwrap().len()).sum();
    assert_eq!(e.status().bytes, on_disk);
    if let Some((lo, _, _)) = e.range(&conv) {
        assert!(lo > 200, "the edited messages were evicted");
        assert!(!stripped(&mut e, &conv, 2300 + 199));
    }
    remove_dir(&dir).unwrap();
}

#[test]
fn what_the_pending_cap_drops_is_fetched_again_not_lost() {
    let dir = tmpdir();
    let mut g = 0;
    let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
    e.max_pending = 2;
    let conv = [1u8; 32];
    let upload = |id: u64| {
        msg(id, ALICE, Body::AttachmentUploaded {
            target: 1,
            attachment: Box::new(crate::attachments::Attachment {
                object: crate::attachments::Asset {
                    filename: "kept-file.jpg".into(),
                    ..Default::default()
                },
                previews: vec![],
                preview: None,
                uploaded: true,
            }),
        })
    };
    // Cached: 11..40, with an upload for 1 and edits of 2, 3, 4 (all below the range): the
    // links of 1 and 2 are dropped.
    let mut p = page(&conv, 11, 40, false);
    p.items[10] = upload(21);
    p.items[11] = edit(22, ALICE, 2, "two pending edit");
    p.items[12] = edit(23, ALICE, 3, "three pending edit");
    p.items[13] = edit(24, ALICE, 4, "four pending edit");
    commit(&mut e, &mut g, vec![Change::Ingest(p)]);
    assert_eq!(plain_count(&e, &conv, "two pending edit"), 0);
    // The upload is not deleted: a stub, fetched again when shown.
    assert_eq!(texts(&mut e, &conv)[&21], "<failed>");
    assert!(e.read(&conv, 21, 21)[0].needs_fetch(0));
    // The targets arrive; the server names 2's edit (whose text the cache no longer has): 2
    // is not stored with its original text, but as a stub fetched again (with the edit).
    let mut older = page(&conv, 1, 10, true);
    older.server_supers = BTreeMap::from([(2, vec![22])]);
    commit(&mut e, &mut g, vec![Change::Ingest(older)]);
    let t = texts(&mut e, &conv);
    assert_eq!(t[&2], "<failed>");
    assert_eq!(t[&3], "three pending edit");
    assert_eq!(plain_count(&e, &conv, "message number 2 "), 0);
    // Fetched again (as a page does with a stub and its stripped edits): the edit applies; the
    // upload is a message again.
    commit(&mut e, &mut g, vec![push(&conv, vec![
        text(2, ALICE, "message number 2 original"),
        edit(22, ALICE, 2, "two pending edit"),
        upload(21),
    ])]);
    let t = texts(&mut e, &conv);
    assert_eq!(t[&2], "two pending edit");
    assert!(t[&21].contains("kept-file.jpg"), "{}", t[&21]);
    assert_eq!(plain_count(&e, &conv, "two pending edit"), 1);
    assert_eq!(plain_count(&e, &conv, "message number 2 "), 0);
    remove_dir(&dir).unwrap();
}

#[test]
fn the_cap_can_change_and_a_full_cache_says_so() {
    let dir = tmpdir();
    let probe = {
        let mut g = 0;
        let mut e = Engine::open(&dir, &KEY, UID, g).unwrap();
        commit(&mut e, &mut g, vec![Change::Ingest(page(&[9; 32], 0, 255, true))]);
        e.m.convs.values().next().unwrap().chunks[&0].size
    };
    remove_dir(&dir).unwrap();
    let mut g = 0;
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, probe * 100).unwrap();
    let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    // 10 chunks each, well under the cap: not full.
    for conv in [&a, &b, &c] {
        commit(&mut e, &mut g, vec![Change::Ingest(page(conv, 0, 2559, true))]);
    }
    assert_eq!(e.status().full_since, None);
    let used = e.status().bytes;
    // Lowering the cap evicts down to it at once, and the cache is full.
    e.set_cap(used / 2);
    commit(&mut e, &mut g, vec![]);
    let s = e.status();
    assert!(s.bytes <= used / 2 / 100 * LOW_WATER_PERCENT, "{} > {}", s.bytes, used / 2);
    let since = s.full_since.expect("full");
    // Kept across a restart (in the manifest).
    drop(e);
    let mut e = Engine::open_with_cap(&dir, &KEY, UID, g, used / 2).unwrap();
    assert_eq!(e.status().full_since, Some(since));
    // Hysteresis: growing back to the cap and evicting again keeps it full (same time); a
    // little less use does not end it either.
    commit(&mut e, &mut g, vec![Change::Ingest(page(&[4; 32], 0, 1023, true))]);
    assert_eq!(e.status().full_since, Some(since));
    let x = e.status().bytes;
    e.set_cap(x * 100 / 85);
    commit(&mut e, &mut g, vec![]);
    assert_eq!(e.status().full_since, Some(since), "at 85% of a slightly larger cap: still full");
    // Raising the cap enough ends it, and filling up again without evicting does not set it.
    e.set_cap(x * 2);
    commit(&mut e, &mut g, vec![]);
    assert_eq!(e.status().full_since, None);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&[5; 32], 0, 511, true))]);
    assert_eq!(e.status().full_since, None);
    // Full again by eviction, then use falling well below the cap (conversations left) ends it.
    e.set_cap(e.status().bytes * 9 / 10);
    commit(&mut e, &mut g, vec![]);
    assert!(e.status().full_since.is_some());
    let convs: Vec<Vec<u8>> = e.m.convs.keys().map(|k| hex::decode(k).unwrap()).collect();
    commit(&mut e, &mut g, convs.iter().skip(1).map(|k| Change::Drop(k.clone())).collect());
    assert_eq!(e.status().full_since, None);
    // Clearing ends it too.
    e.set_cap(e.status().bytes / 2);
    commit(&mut e, &mut g, vec![Change::Ingest(page(&a, 0, 2559, true))]);
    assert!(e.status().full_since.is_some());
    commit(&mut e, &mut g, vec![Change::Clear]);
    assert_eq!(e.status().full_since, None);
    remove_dir(&dir).unwrap();
}

#[test]
fn caps_the_user_may_set() {
    assert!(valid_cap(MIN_CAP) && valid_cap(DEFAULT_CAP) && valid_cap(MAX_CAP));
    assert!(!valid_cap(MIN_CAP - 1) && !valid_cap(MAX_CAP + 1) && !valid_cap(0));
}

#[test]
fn invalidated_cache_bodies_keep_edit_identity_across_restart_and_refetch() {
    let dir = tmpdir();
    let mut generation = 0;
    let conv = [1; 32];
    let mut e = Engine::open(&dir, &KEY, UID, generation).unwrap();
    let mut initial = page(&conv, 1, 6, true);
    initial.items[5] = msg(6, ALICE, Body::Edit { target: 5, body: "edited-away-canary".into() });
    commit(&mut e, &mut generation, vec![Change::Ingest(initial)]);
    commit(&mut e, &mut generation, vec![Change::Unstore { conv: conv.to_vec(), ids: BTreeSet::from([5, 6]) }]);
    drop(e);
    let mut e = Engine::open(&dir, &KEY, UID, generation).unwrap();
    let recs = e.read(&conv, 5, 6);
    let target = recs.iter().find(|r| r.id == 5).unwrap();
    assert!(matches!(target.kind, Kind::Failed));
    assert_eq!(target.edited_by, 6);
    let edit = recs.iter().find(|r| r.id == 6).unwrap();
    assert_eq!(edit.stripped_edit(), Some((5, ALICE.to_string(), [6; 32])));
    assert!(matches!(&edit.message().unwrap().body, Body::Edit { body, .. } if body.is_empty()));
    drop(recs);
    commit(&mut e, &mut generation, vec![Change::Ingest(Ingest {
        conv: conv.to_vec(), items: vec![text(5, ALICE, "the original must not return")], ..Default::default()
    })]);
    let rec = e.read(&conv, 5, 5).remove(0);
    assert!(matches!(rec.kind, Kind::Failed));
    assert_eq!(rec.edited_by, 6, "the original cannot erase the required edit");
    drop(rec);
    // A newer verified author edit can recover the message without revealing its original.
    commit(&mut e, &mut generation, vec![Change::Ingest(Ingest {
        conv: conv.to_vec(),
        items: vec![text(5, ALICE, "original"), msg(7, ALICE, Body::Edit { target: 5, body: "new valid text".into() })],
        ..Default::default()
    })]);
    let rec = e.read(&conv, 5, 5).remove(0);
    assert_eq!(rec.edited_by, 7);
    assert!(matches!(&rec.message().unwrap().body, Body::Text { body, .. } if body == "new valid text"));
    drop(e);
    remove_dir(&dir).unwrap();
}

#[test]
fn invalidating_an_edit_purges_only_its_actual_authored_disk_derivative() {
    let dir = tmpdir();
    let mut generation = 0;
    let conv = [1; 32];
    let mut e = Engine::open(&dir, &KEY, UID, generation).unwrap();
    let mut initial = page(&conv, 1, 10, true);
    initial.items[5] = msg(6, ALICE, Body::Edit { target: 5, body: "applied six".into() });
    initial.items[6] = msg(7, ALICE, Body::Edit { target: 5, body: "newer seven".into() });
    initial.items[8] = msg(9, BOB, Body::Edit { target: 8, body: "wrong author".into() });
    // Synthetic contradictory provenance exercises the author guard independently of the
    // exact-ID guard; an edit's claim cannot vouch for a different author's body.
    initial.items[7].cached_edit = Some(9);
    commit(&mut e, &mut generation, vec![Change::Ingest(initial)]);
    commit(&mut e, &mut generation, vec![Change::Unstore { conv: conv.to_vec(), ids: BTreeSet::from([6, 9]) }]);
    let newer = e.read(&conv, 5, 5).remove(0);
    assert_eq!(newer.edited_by, 7, "rejecting an older edit cannot remove a newer body");
    assert!(matches!(&newer.message().unwrap().body, Body::Text { body, .. } if body == "newer seven"));
    assert!(e.read(&conv, 8, 8)[0].message().is_some(), "a forged author claim cannot remove another author's target");
    // The target need not be present in a loaded thread: edit-only invalidation reaches its
    // exact persisted derivative and remembers the prerequisite over another cache open.
    commit(&mut e, &mut generation, vec![Change::Unstore { conv: conv.to_vec(), ids: BTreeSet::from([7]) }]);
    drop(e);
    let mut e = Engine::open(&dir, &KEY, UID, generation).unwrap();
    let derived = e.read(&conv, 5, 5).remove(0);
    assert!(matches!(derived.kind, Kind::Failed));
    assert_eq!(derived.edited_by, 7);
    drop(e);
    remove_dir(&dir).unwrap();
}

#[test]
fn invalidating_changes_never_loses_legitimate_deletes_or_history_tombstones() {
    let dir = tmpdir();
    let mut generation = 0;
    let conv = [1; 32];
    let mut e = Engine::open(&dir, &KEY, UID, generation).unwrap();
    let initial = page(&conv, 1, 10, true);
    commit(&mut e, &mut generation, vec![Change::Ingest(initial)]);
    let changes = Ingest {
        conv: conv.to_vec(),
        items: vec![
            msg(11, ALICE, Body::Delete { targets: vec![5] }),
            msg(12, ALICE, Body::DeleteHistory { upto: 4 }),
        ],
        admin: BTreeSet::from([12]),
        ..Default::default()
    };
    commit(&mut e, &mut generation, vec![Change::Ingest(changes)]);
    commit(&mut e, &mut generation, vec![Change::Unstore { conv: conv.to_vec(), ids: BTreeSet::from([3, 5, 11, 12]) }]);
    drop(e);
    let mut e = Engine::open(&dir, &KEY, UID, generation).unwrap();
    commit(&mut e, &mut generation, vec![Change::Ingest(Ingest {
        conv: conv.to_vec(), items: vec![text(3, ALICE, "old history"), text(5, ALICE, "deleted text")], ..Default::default()
    })]);
    for r in e.read_ids(&conv, &BTreeSet::from([3, 5])) {
        assert!(r.is_deleted(), "revocation invalidation must never undo a privacy deletion");
    }
    let known = e.known_deletes(&conv, &BTreeSet::from([3, 5]));
    assert!(known.purge_below > 3 && known.deleted.contains_key(&5));
    drop(e);
    remove_dir(&dir).unwrap();
}
