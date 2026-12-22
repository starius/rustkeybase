//! MBv1 messages (`unboxV1`, `chat/boxer.go`): from before teams, secretboxed with the
//! conversation key itself, with the header signed inside the header plaintext.
//!
//! The signature covers Go's re-encoding of the decoded `HeaderPlaintextV1` without its
//! signature (`verifyMessageHeaderV1` marshals the struct again with go-codec), not the bytes we
//! received. [`canonical_header`] rebuilds exactly that encoding: go-codec writes struct fields
//! in name order, drops unknown fields, writes zero values for missing ones (`nil` for byte
//! strings and slices), omits only `omitempty` pointers that are nil, and uses minimal integer
//! widths, `str` for strings and `bin` for byte strings (`MsgpackHandle{WriteExt: true}`).

use super::*;

/// Signature prefix of MBv1 header signatures (`SignaturePrefixChatMBv1`).
const PREFIX_MBV1: &str = "Keybase-Chat-1";

/// Unbox an MBv1 (or unversioned) message with the conversation key `key` (used as is).
pub(super) fn unbox(
    boxed: &Value,
    sh: &Value,
    ch: &Value,
    conv: &Conversation,
    key: &[u8; 32],
    users: &HashMap<String, User>,
) -> Result<Message> {
    if !bytes(boxed, "verifyKey").is_empty() {
        return Err(chat_err("populated verify key in MBv1"));
    }
    let hc = field(boxed, "headerCiphertext").ok_or_else(|| chat_err("no header ciphertext"))?;
    let header_hash = sha256(&bytes(hc, "e"));
    let bc = field(boxed, "bodyCiphertext")
        .cloned()
        .unwrap_or(Value::Nil);
    let body_gone = bytes(&bc, "e").is_empty();

    let open = |d: &Value| -> Result<Value> {
        let n: [u8; 24] = bytes(d, "n")
            .try_into()
            .map_err(|_| chat_err("bad nonce length"))?;
        msgpack::decode(&secretbox_open(key, &n, &bytes(d, "e"))?)
    };
    let hp = open(hc)?;
    if int(&hp, "version") != 1 {
        return Err(chat_err("header plaintext needs a newer client"));
    }
    let hv = field(&hp, "v1").ok_or_else(|| chat_err("header plaintext without v1"))?;

    // verifyMessageHeaderV1: body hash, sender key at ctime, header signature.
    let body_hash = bytes(hv, "bodyHash");
    if !body_gone && sha256(&bytes(&bc, "e"))[..] != body_hash[..] {
        return Err(chat_err("body hash mismatch"));
    }
    let sig = field(hv, "headerSignature").ok_or_else(|| chat_err("unsigned MBv1 header"))?;
    let verify = Kid::from_bytes(bytes(sig, "k"))?;
    let sender_uid = hex::encode(bytes(hv, "sender"));
    let sender_device = hex::encode(bytes(hv, "senderDevice"));
    let ctime = int(sh, "ctime");
    let user = users
        .get(&sender_uid)
        .ok_or_else(|| chat_err(format!("sender {sender_uid} not loaded")))?;
    let SenderKey {
        device,
        revoked_later,
        past_incarnation,
        eldest_seqno,
    } = check_sender_key(user, &verify, true, &sender_device, ctime)?;
    let signature: [u8; 64] = bytes(sig, "s")
        .try_into()
        .map_err(|_| chat_err("bad header signature length"))?;
    let signed = msgpack::encode(&canonical_header(hv)?);
    match int(sig, "v") {
        0 | 1 => verify.verify(&signed, &signature),
        2 => verify.verify(
            &[PREFIX_MBV1.as_bytes(), b"\0", &signed].concat(),
            &signature,
        ),
        v => Err(chat_err(format!("unknown signature version {v}"))),
    }
    .map_err(|_| chat_err("header signature invalid"))?;

    // compareHeadersMBV1 (sender and device first, as unboxV1), then checkInvariants.
    for k in [
        "sender",
        "senderDevice",
        "conv",
        "tlfName",
        "tlfPublic",
        "messageType",
        "prev",
    ] {
        if norm(field(ch, k)) != norm(field(hv, k)) {
            return Err(chat_err(format!(
                "server header does not match the signed {k}"
            )));
        }
    }
    let triple = field(hv, "conv").ok_or_else(|| chat_err("no conv triple"))?;
    if !derivable(
        &bytes(triple, "tlfid"),
        int(triple, "topicType"),
        &bytes(triple, "topicID"),
        &conv.id,
    ) {
        return Err(chat_err("message belongs to another conversation"));
    }
    if field(hv, "em").is_some() || field(hv, "b").is_some() {
        return Err(chat_err("MBv1 header with ephemeral or bot metadata"));
    }

    let typ = int(hv, "messageType");
    let body = if body_gone {
        Body::Deleted
    } else {
        let bp = open(&bc)?;
        if int(&bp, "version") != 1 {
            return Err(chat_err("body needs a newer client"));
        }
        let mb = field(&bp, "v1")
            .and_then(|v| field(v, "messageBody"))
            .ok_or_else(|| chat_err("body plaintext without v1"))?;
        let nil_body = matches!(norm(Some(mb)), Value::Map(m)
            if m.iter().all(|(k, v)| k.as_str() == Some("messageType") && v.as_i64() == Some(0)));
        if nil_body {
            Body::Empty
        } else if int(mb, "messageType") != typ {
            return Err(chat_err("body type does not match the header"));
        } else {
            parse_body(mb, typ)
        }
    };
    Ok(Message {
        id: uint(sh, "messageID"),
        ctime,
        typ,
        sender_uid,
        sender_device,
        sender_name: user.username.clone(),
        device_name: device.name.clone(),
        revoked_later,
        past_incarnation,
        sender_eldest_seqno: eldest_seqno,
        body,
        header_hash,
        body_hash: body_hash.try_into().ok(),
        prev: list(hv, "prev")
            .iter()
            .map(|p| {
                Ok((
                    uint(p, "id"),
                    bytes(p, "hash")
                        .try_into()
                        .map_err(|_| chat_err("bad prev hash"))?,
                ))
            })
            .collect::<Result<_>>()?,
        outbox_id: bytes(hv, "outboxID"),
        bot_uid: None,
    })
}

/// How a field of a Go struct is decoded and re-encoded.
#[derive(Clone, Copy)]
enum Ty {
    /// `string`: str (bin decodes too).
    Str,
    /// `[]byte` types: bin, `nil` stays `nil`.
    Bytes,
    Bool,
    /// Any integer type (go-codec writes the minimal width either way).
    Int,
    Struct(&'static [(&'static str, Ty)]),
    /// `[]T`: `nil` stays `nil`.
    Slice(&'static Ty),
    /// `*T` with `omitempty`: omitted when nil.
    Ptr(&'static Ty),
}

const CONV_TRIPLE: Ty = Ty::Struct(&[
    ("tlfid", Ty::Bytes),
    ("topicType", Ty::Int),
    ("topicID", Ty::Bytes),
]);
const PREV: Ty = Ty::Struct(&[("id", Ty::Int), ("hash", Ty::Bytes)]);
const OUTBOX_INFO: Ty = Ty::Struct(&[("prev", Ty::Int), ("composeTime", Ty::Int)]);
const MERKLE_ROOT: Ty = Ty::Struct(&[("seqno", Ty::Int), ("hash", Ty::Bytes)]);
const EPHEMERAL: Ty = Ty::Struct(&[("l", Ty::Int), ("g", Ty::Int), ("u", Ty::Ptr(&Ty::Str))]);

/// `chat1.HeaderPlaintextV1` without `headerSignature` (always nil when signing).
const HEADER_V1: Ty = Ty::Struct(&[
    ("conv", CONV_TRIPLE),
    ("tlfName", Ty::Str),
    ("tlfPublic", Ty::Bool),
    ("messageType", Ty::Int),
    ("prev", Ty::Slice(&PREV)),
    ("sender", Ty::Bytes),
    ("senderDevice", Ty::Bytes),
    ("kbfsCryptKeysUsed", Ty::Ptr(&Ty::Bool)),
    ("bodyHash", Ty::Bytes),
    ("outboxInfo", Ty::Ptr(&OUTBOX_INFO)),
    ("outboxID", Ty::Ptr(&Ty::Bytes)),
    ("merkleRoot", Ty::Ptr(&MERKLE_ROOT)),
    ("em", Ty::Ptr(&EPHEMERAL)),
    ("b", Ty::Ptr(&Ty::Bytes)),
]);

/// What Go signs for a decoded MBv1 header plaintext `hv`: `marshal(hv with headerSignature =
/// nil)`. Ready for [`msgpack::encode`].
pub(super) fn canonical_header(hv: &Value) -> Result<Value> {
    canonical(Some(hv), HEADER_V1)?.ok_or_else(|| chat_err("empty MBv1 header"))
}

/// Decode `v` (`None`: absent) as Go would into `ty`, and encode it again. `Ok(None)`: an
/// omitted field.
fn canonical(v: Option<&Value>, ty: Ty) -> Result<Option<Value>> {
    let v = v.filter(|v| !v.is_nil());
    let bad = |what: &str| chat_err(format!("MBv1 header: bad {what}"));
    Ok(Some(match ty {
        Ty::Ptr(inner) => match v {
            None => return Ok(None),
            Some(_) => return canonical(v, *inner),
        },
        Ty::Str => match v {
            None => Value::from(""),
            Some(Value::String(s)) => Value::String(s.clone()),
            Some(Value::Binary(b)) => Value::String(
                std::str::from_utf8(b)
                    .map_err(|_| bad("string"))?
                    .to_string()
                    .into(),
            ),
            Some(_) => return Err(bad("string")),
        },
        Ty::Bytes => match v {
            None => Value::Nil,
            Some(x) => Value::Binary(match x {
                Value::String(s) => s.as_bytes().to_vec(),
                x => msgpack::as_bytes(x).map_err(|_| bad("bytes"))?,
            }),
        },
        Ty::Bool => Value::Boolean(match v {
            None => false,
            Some(Value::Boolean(b)) => *b,
            Some(_) => return Err(bad("bool")),
        }),
        Ty::Int => match v {
            None => Value::from(0),
            Some(Value::Integer(i)) => Value::Integer(*i),
            Some(_) => return Err(bad("integer")),
        },
        Ty::Slice(elem) => match v {
            None => Value::Nil,
            Some(Value::Array(a)) => Value::Array(
                a.iter()
                    .map(|x| canonical(Some(x), *elem).map(|x| x.unwrap_or(Value::Nil)))
                    .collect::<Result<_>>()?,
            ),
            Some(_) => return Err(bad("list")),
        },
        Ty::Struct(fields) => {
            if v.is_some_and(|v| !v.is_map()) {
                return Err(bad("struct"));
            }
            let mut out = Vec::new();
            for (name, fty) in fields {
                let x = v.and_then(|v| msgpack::get(v, name));
                if let Some(x) = canonical(x, *fty)? {
                    out.push((*name, x));
                }
            }
            msgpack::map(out)
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::{Device, KeyInfo};

    /// Canned MBv1 messages from `chat/boxer_canned_test.go` (KBFS TLF alice25,bob25, key
    /// generation 1).
    struct Canned {
        key: &'static str,
        verify_key: &'static str,
        sender_uid: &'static str,
        sender_device: &'static str,
        header_hash: &'static str,
        boxed: &'static str,
    }

    const KEY: &str = "087655cbd18e65e4722127485d65ab70edcc7eddeddbb557e033254ebd325f32";

    fn canned() -> Vec<Canned> {
        include_str!("v1_canned.txt")
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|l| {
                let f: Vec<&'static str> = l.split_whitespace().collect();
                Canned {
                    key: KEY,
                    verify_key: f[0],
                    sender_uid: f[1],
                    sender_device: f[2],
                    header_hash: f[3],
                    boxed: f[4],
                }
            })
            .collect()
    }

    fn user_for(c: &Canned) -> User {
        let kid = Kid::from_hex(c.verify_key).unwrap();
        let mut u = User {
            uid: c.sender_uid.into(),
            username: "alice25".into(),
            ..Default::default()
        };
        u.keys.insert(
            kid.clone(),
            KeyInfo {
                kid: kid.clone(),
                sibkey: true,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: 0,
                revoked_at: None,
            },
        );
        u.devices.insert(
            c.sender_device.into(),
            Device {
                id: c.sender_device.into(),
                name: "home thing".into(),
                typ: "desktop".into(),
                status: 1,
            },
        );
        u.kid_to_device.insert(kid, c.sender_device.into());
        u
    }

    fn conv_of(boxed: &Value) -> Conversation {
        let t = field(field(boxed, "clientHeader").unwrap(), "conv").unwrap();
        let (tlfid, topic_id, topic_type) =
            (bytes(t, "tlfid"), bytes(t, "topicID"), int(t, "topicType"));
        let h = sha256(&[&tlfid[..], &topic_id, topic_type.to_string().as_bytes()].concat());
        Conversation {
            id: h.to_vec(),
            tlfid,
            topic_type,
            topic_id,
            members_type: MEMBERS_IMPTEAMUPGRADE,
            visibility: VISIBILITY_PRIVATE,
            status: 0,
            member_status: 0,
            read_msgid: 0,
            max_msgid: 0,
            mtime: 0, version: 0,
            summaries: vec![],
            reset_uids: vec![],
            finalized_by: None,
            supersedes: vec![],
            superseded_by: vec![],
            notifications: Default::default(),
            retention: Default::default(),
            expunge_upto: 0,
        }
    }

    fn run(c: &Canned, boxed: &Value, users: &HashMap<String, User>) -> Result<Message> {
        let key: [u8; 32] = hex::decode(c.key).unwrap().try_into().unwrap();
        let sh = field(boxed, "serverHeader").unwrap();
        let ch = field(boxed, "clientHeader").unwrap();
        unbox(boxed, sh, ch, &conv_of(boxed), &key, users)
    }

    #[test]
    fn canned_v1_messages_verify() {
        let all = canned();
        assert_eq!(all.len(), 5);
        let mut got = Vec::new();
        for c in &all {
            let boxed = msgpack::decode(&hex::decode(c.boxed).unwrap()).unwrap();
            let users = HashMap::from([(c.sender_uid.to_string(), user_for(c))]);
            let m = run(c, &boxed, &users).unwrap();
            assert_eq!(hex::encode(m.header_hash), c.header_hash);
            assert_eq!(m.sender_name, "alice25");
            assert_eq!(m.device_name, "home thing");
            assert!(!m.revoked_later && !m.past_incarnation);
            got.push((m.id, m.typ, m.body, m.prev));
        }
        assert!(matches!(got[0], (1, MT_TLFNAME, Body::Empty, ref p) if p.is_empty()));
        assert!(matches!(&got[1].2, Body::Text { body, .. } if body == "test1"));
        assert_eq!(got[1].3[0].0, 1);
        assert_eq!(hex::encode(got[1].3[0].1), all[0].header_hash);
        assert!(matches!(got[2], (3, MT_TEXT, Body::Deleted, _)));
        assert!(matches!(got[3], (4, MT_EDIT, Body::Deleted, _)));
        assert!(matches!(&got[4].2, Body::Delete { targets } if targets == &[3, 4]));
    }

    #[test]
    fn canned_v1_tampering_fails() {
        let c = &canned()[1];
        let users = HashMap::from([(c.sender_uid.to_string(), user_for(c))]);
        let good = msgpack::decode(&hex::decode(c.boxed).unwrap()).unwrap();
        // The signed header is re-encoded: changing what it decodes to breaks the signature.
        let key: [u8; 32] = hex::decode(c.key).unwrap().try_into().unwrap();
        let hc = field(&good, "headerCiphertext").unwrap();
        let n: [u8; 24] = bytes(hc, "n").try_into().unwrap();
        let mut hp = msgpack::decode(&secretbox_open(&key, &n, &bytes(hc, "e")).unwrap()).unwrap();
        let canon = msgpack::encode(&canonical_header(field(&hp, "v1").unwrap()).unwrap());
        if let Value::Map(m) = &mut hp
            && let Some((_, Value::Map(v1))) = m.iter_mut().find(|(k, _)| k.as_str() == Some("v1"))
            && let Some((_, t)) = v1.iter_mut().find(|(k, _)| k.as_str() == Some("tlfName"))
        {
            *t = Value::from("alice25,bob26");
        }
        let changed = msgpack::encode(&canonical_header(field(&hp, "v1").unwrap()).unwrap());
        assert_ne!(canon, changed);
        // Re-sealed with the changed name (and the server header to match): the signature fails.
        let mut forged = good.clone();
        let set = |v: &mut Value, path: &[&str], x: Value| {
            let mut at = v;
            for k in path {
                let Value::Map(m) = at else { panic!() };
                at = &mut m
                    .iter_mut()
                    .find(|(kk, _)| kk.as_str() == Some(k))
                    .unwrap()
                    .1;
            }
            *at = x;
        };
        set(
            &mut forged,
            &["headerCiphertext", "e"],
            msgpack::bin(crate::crypto::secretbox_seal(
                &key,
                &n,
                &msgpack::encode(&hp),
            )),
        );
        set(
            &mut forged,
            &["clientHeader", "tlfName"],
            "alice25,bob26".into(),
        );
        let err = run(c, &forged, &users).unwrap_err().to_string();
        assert!(err.contains("header signature invalid"), "{err}");
        assert!(run(c, &good, &users).is_ok());

        // Another sender key, a revoked key, a wrong conversation key: all fail.
        let mut other = user_for(c);
        for k in other.keys.values_mut() {
            k.status = KeyStatus::Revoked;
            k.revoked_at = Some((2, 0));
        }
        let revoked = HashMap::from([(c.sender_uid.to_string(), other)]);
        assert!(run(c, &good, &revoked).is_err());
        assert!(run(c, &good, &HashMap::new()).is_err());
        let bad_key = Canned {
            key: "00000000000000000000000000000000000000000000000000000000000000ff",
            ..canned().remove(1)
        };
        assert!(run(&bad_key, &good, &users).is_err());
    }

    #[test]
    fn canonical_rules() {
        // Unknown fields dropped, missing ones zero, nil slices nil, keys in name order,
        // strings from bin, omitempty pointers only when set.
        let hv = msgpack::map([
            ("zzz", Value::from(1)),
            ("tlfName", msgpack::bin(b"a,b".to_vec())),
            ("kbfsCryptKeysUsed", Value::Boolean(false)),
            ("headerSignature", msgpack::map([("v", Value::from(1))])),
        ]);
        let c = canonical_header(&hv).unwrap();
        let keys: Vec<&str> = c
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str().unwrap())
            .collect();
        assert_eq!(
            keys,
            [
                "bodyHash",
                "conv",
                "kbfsCryptKeysUsed",
                "messageType",
                "prev",
                "sender",
                "senderDevice",
                "tlfName",
                "tlfPublic"
            ]
        );
        assert_eq!(msgpack::get(&c, "prev"), Some(&Value::Nil));
        assert_eq!(msgpack::get(&c, "tlfName"), Some(&Value::from("a,b")));
        assert_eq!(
            msgpack::get(msgpack::get(&c, "conv").unwrap(), "topicType"),
            Some(&Value::from(0))
        );
    }
}
