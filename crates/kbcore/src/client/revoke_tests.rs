use super::*;

fn revocation_session(api: Api) -> (std::path::PathBuf, Arc<Online>, PendingRevoke) {
    use crate::user::{Device, KeyInfo, KeyStatus};
    let (directory, mut online, _) = super::super::tests::dispatcher_session(
        crate::conn::ChatConn::disconnected_for_test());
    Arc::get_mut(&mut online).unwrap().api = api;
    let peer = crate::crypto::DeviceKeys::generate();
    let mut user = User { uid: "synthetic-own-user".into(), tail: Some((10, [7; 32])), ..Default::default() };
    for (id, keys) in [(online.device_id.as_str(), &online.keys), ("other-device", &peer)] {
        user.devices.insert(id.into(), Device { id: id.into(), name: id.into(), typ: "desktop".into(), status: 1 });
        for (kid, sibkey) in [(keys.sig.kid(), true), (keys.dh.kid(), false)] {
            user.kid_to_device.insert(kid.clone(), id.into());
            user.keys.insert(kid.clone(), KeyInfo { kid, sibkey, status: KeyStatus::Active,
                parent: None, delegated_ctime: 0, revoked_at: None });
        }
    }
    let pending = PendingRevoke { device_id: "other-device".into(), device_name: "Other device".into(),
        kids: devices::device_kids(&user, "other-device").iter().map(Kid::to_hex).collect(),
        seqno: 11, lease_id: "synthetic-old-lease".into(), ..Default::default() };
    *online.me.lock().unwrap() = Arc::new(Me { user, puks: PukRing::default() });
    (directory, online, pending)
}

/// A loopback key/multi/downgrade endpoint. None means the request was read
/// but the connection ended before any acknowledgement.
async fn revoke_server(replies: Vec<Option<serde_json::Value>>) -> (Api, tokio::task::JoinHandle<Vec<String>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Api::for_test(format!("http://{}/", listener.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
            let mut bytes = Vec::new();
            let header_end = loop {
                let mut buf = [0; 2048];
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") { break at + 4; }
                assert!(bytes.len() < 64 * 1024);
            };
            let length = String::from_utf8_lossy(&bytes[..header_end]).lines().find_map(|line|
                line.to_ascii_lowercase().strip_prefix("content-length:").and_then(|n| n.trim().parse::<usize>().ok())).unwrap_or(0);
            while bytes.len() < header_end + length {
                let mut buf = [0; 2048];
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
            }
            requests.push(String::from_utf8(bytes).unwrap());
            if let Some(reply) = reply {
                let body = reply.to_string();
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
        }
        requests
    });
    (api, server)
}

fn apply_test_revoke(online: &Online, pending: &PendingRevoke) {
    let current = online.me();
    let mut user = current.user.clone();
    for kid in &pending.kids {
        user.keys.get_mut(&Kid::from_hex(kid).unwrap()).unwrap().status = crate::user::KeyStatus::Revoked;
    }
    user.tail = Some((pending.seqno, [8; 32]));
    *online.me.lock().unwrap() = Arc::new(Me { user, puks: PukRing::default() });
}

#[tokio::test]
async fn interrupted_revoke_retries_same_target_without_dropping_the_barrier() {
    use serde_json::json;
    // A lost cancellation reply is just as recoverable as an acknowledged one;
    // neither permits publication while the anchored chain remains unchanged.
    for lost_cancel in [false, true] {
        let ok = json!({"status":{"code":0}});
        let (api, server) = revoke_server(vec![None, (!lost_cancel).then(|| ok.clone()), Some(ok)]).await;
        let (directory, online, pending) = revocation_session(api);
        online.set_pending_revoke(Some(pending.clone())).await.unwrap();
        assert!(online.post_revoke_attempt(&devices::Prepared::for_test(pending.clone()), false).await.is_err());
        assert_eq!(online.store.read(|d| d.pending_revoke.clone()), Some(pending.clone()));
        assert!(online.start_revoke("a-different-device").await.is_err());
        let RevokeStart::Retry(previous) = online.start_revoke("other-device").await.unwrap() else { panic!("same target must be retryable") };
        assert_eq!(previous, pending);
        assert_eq!(online.reconcile_revoke(&pending).await.unwrap(), devices::Settled::Unknown);
        assert_eq!(online.store.read(|d| d.pending_revoke.clone()), Some(pending.clone()), "cancellation and unfinished preparation never clear the barrier");
        assert!(online.device_list(&HashMap::new()).iter().any(|d| d.id == "other-device" && d.revocation_pending));
        let next = PendingRevoke { lease_id: "synthetic-new-lease".into(), ..pending.clone() };
        for changed in [PendingRevoke { device_id: "another".into(), ..next.clone() },
            PendingRevoke { kids: vec![online.keys.sig.kid().to_hex()], ..next.clone() },
            PendingRevoke { seqno: pending.seqno - 1, ..next.clone() }] {
            assert!(online.record_revoke_attempt(&pending, &changed).await.is_err());
            assert_eq!(online.store.read(|d| d.pending_revoke.clone()), Some(pending.clone()));
        }
        online.record_revoke_attempt(&pending, &next).await.unwrap();
        online.settle_revoke(&pending).await.unwrap();
        assert_eq!(online.store.read(|d| d.pending_revoke.clone()), Some(next.clone()), "an old completion cannot clear the retry record");
        online.post_revoke_attempt(&devices::Prepared::for_test(next.clone()), true).await.unwrap();
        assert_eq!(online.reconcile_revoke(&next).await.unwrap(), devices::Settled::Unknown, "a successful post still waits for the anchored chain");
        apply_test_revoke(&online, &next);
        assert_eq!(online.reconcile_revoke(&next).await.unwrap(), devices::Settled::Applied);
        assert!(online.store.read(|d| d.pending_revoke.is_none()));
        let requests = server.await.unwrap();
        assert!(requests[0].starts_with("POST /key/multi.json "));
        assert!(requests[1].starts_with("POST /downgrade/cancel.json "));
        assert!(requests[1].ends_with("downgrade_lease_id=synthetic-old-lease"));
        assert!(requests[2].starts_with("POST /key/multi.json "));
        assert!(requests[2].contains("synthetic-new-lease"));
        drop(online);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[tokio::test]
async fn revoke_lost_post_reply_settles_applied_without_reposting() {
    let (api, server) = revoke_server(vec![None]).await;
    let (directory, online, pending) = revocation_session(api);
    online.set_pending_revoke(Some(pending.clone())).await.unwrap();
    assert!(online.post_revoke_attempt(&devices::Prepared::for_test(pending.clone()), false).await.is_err());
    // Model the refreshed Merkle-anchored self: the server applied the request
    // but the acknowledgement was lost. Recovery must not revoke it a second time.
    apply_test_revoke(&online, &pending);
    assert!(matches!(online.start_revoke("other-device").await.unwrap(), RevokeStart::Applied));
    assert!(online.store.read(|d| d.pending_revoke.is_none()));
    assert_eq!(server.await.unwrap().len(), 1);
    drop(online);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn rejected_retry_keeps_the_earlier_uncertain_revocation_barrier() {
    use serde_json::json;
    let (api, server) = revoke_server(vec![Some(json!({"status":{"code":100,"name":"BAD_REQUEST","desc":"refused"}})), Some(json!({"status":{"code":0}}))]).await;
    let (directory, online, pending) = revocation_session(api);
    online.set_pending_revoke(Some(pending.clone())).await.unwrap();
    let error = online.post_revoke_attempt(&devices::Prepared::for_test(pending.clone()), true).await.unwrap_err();
    assert!(crate::provision::is_rejection(&error));
    assert_eq!(online.store.read(|d| d.pending_revoke.clone()), Some(pending.clone()));
    assert_eq!(online.reconcile_revoke(&pending).await.unwrap(), devices::Settled::Unknown);
    assert_eq!(server.await.unwrap().len(), 2);
    drop(online);
    std::fs::remove_dir_all(directory).unwrap();
}
