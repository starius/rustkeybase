use super::*;

fn app(mode: NotificationMode) -> (App, ConvId) {
    let mut app = super::super::tests::app();
    drop(app.enter_main(Account {
        username: "me".into(),
    }));
    app.foreground = false;
    app.notify = Some(NotifyLevel::Off);
    let id = ConvId("attention-chat".into());
    let mut chat = super::super::tests::summary(&id);
    chat.notifications.desktop = mode;
    chat.notifications.channel_wide = false;
    chat.read_upto = 10;
    chat.max_id = 10;
    app.inbox.data = Some(vec![chat]);
    (app, id)
}

fn message(id: MsgId, body: &str) -> ChatMessage {
    ChatMessage {
        id,
        sender: "other".into(),
        sender_device: String::new(),
        outbox_id: None,
        ts: id as i64,
        body: Body::Text(body.into()),
        edited: false,
        verification: Verification::Verified,
        reactions: vec![],
        reply_to: None,
        explode: None,
        sender_is_bot: false,
        bot: None,
    }
}

fn incoming(app: &mut App, id: &ConvId, message: ChatMessage) {
    drop(app.on_event(Event::NewMessage(id.clone(), message)));
}

#[test]
fn ordinary_unread_is_bold_but_only_any_activity_has_attention_with_global_notifications_off() {
    for (mode, dot) in [
        (NotificationMode::AnyActivity, true),
        (NotificationMode::Mentions, false),
        (NotificationMode::Never, false),
    ] {
        let (mut app, id) = app(mode);
        incoming(&mut app, &id, message(11, "ordinary text"));
        let chat = app.conv(&id).unwrap();
        assert!(app.chat_has_unread(chat));
        assert_eq!(app.chat_has_attention(chat), dot);
        assert_eq!(app.account_has_attention(), dot);
        assert!(
            app.popups.is_empty(),
            "global Off still disables desktop notifications"
        );
    }
}

#[test]
fn mentions_and_verified_replies_get_attention_and_ignore_channel_mentions_is_independent() {
    let (mut app, id) = app(NotificationMode::Mentions);
    incoming(&mut app, &id, message(11, "@here normal channel-wide ping"));
    assert!(!app.account_has_attention());
    app.conv_mut(&id).unwrap().notifications.channel_wide = true;
    assert!(app.account_has_attention());
    app.conv_mut(&id).unwrap().notifications.channel_wide = false;
    assert!(!app.account_has_attention());
    incoming(&mut app, &id, message(12, "hello @ME"));
    assert!(app.account_has_attention());
    app.conv_mut(&id).unwrap().read_upto = 12;
    assert!(!app.chat_has_attention(app.conv(&id).unwrap()));
    let mut reply = message(13, "reply with no mention");
    reply.reply_to = Some(ReplyRef {
        id: 8,
        parent: Some(("ME".into(), "parent".into())),
        warnings: vec![],
    });
    incoming(&mut app, &id, reply);
    assert!(app.account_has_attention());
    app.conv_mut(&id).unwrap().notifications.desktop = NotificationMode::Never;
    assert!(!app.account_has_attention());
    assert!(app.chat_has_unread(app.conv(&id).unwrap()));
}

#[test]
fn unverified_mentions_own_sends_and_unverified_quoted_parents_never_create_attention() {
    let (mut app, id) = app(NotificationMode::Mentions);
    let mut warned = message(11, "@me");
    warned.verification = Verification::Warning("unverified device".into());
    incoming(&mut app, &id, warned);
    assert!(!app.account_has_attention());
    let mut own = message(12, "@me");
    own.sender = "me".into();
    incoming(&mut app, &id, own);
    assert!(!app.account_has_attention());
    let mut reply = message(13, "reply");
    reply.reply_to = Some(ReplyRef {
        id: 8,
        parent: Some(("me".into(), "parent".into())),
        warnings: vec!["invalid parent".into()],
    });
    incoming(&mut app, &id, reply);
    assert!(!app.account_has_attention());
    incoming(&mut app, &id, message(14, "@me_other"));
    assert!(!app.account_has_attention());
}

#[test]
fn desktop_badges_cover_unloaded_history_without_treating_total_unread_as_mentions() {
    let (mut app, id) = app(NotificationMode::Mentions);
    let chat = app.conv_mut(&id).unwrap();
    chat.unread = true;
    chat.max_id = 30;
    chat.unread_total = Some(20);
    assert!(app.chat_has_unread(app.conv(&id).unwrap()));
    assert!(!app.account_has_attention());
    app.conv_mut(&id).unwrap().unread_count = 1;
    assert!(app.account_has_attention());
    app.conv_mut(&id).unwrap().muted = true;
    assert!(!app.account_has_attention());
    app.conv_mut(&id).unwrap().muted = false;
    app.conv_mut(&id).unwrap().notifications.desktop = NotificationMode::Never;
    assert!(!app.account_has_attention());
}

#[test]
fn policy_changes_do_not_relabel_old_any_activity_badges_as_mentions() {
    let (mut app, id) = app(NotificationMode::AnyActivity);
    let chat = app.conv_mut(&id).unwrap();
    chat.unread = true;
    chat.unread_count = 8;
    chat.unread_total = Some(8);
    chat.max_id = 18;
    let mut changed = app.conv(&id).unwrap().clone();
    changed.notifications.desktop = NotificationMode::Mentions;
    app.apply_summary(changed);
    assert!(
        !app.account_has_attention(),
        "the old AnyActivity count is not mention evidence"
    );
    assert!(app.attention.refresh);
    // A badge push under the current policy is usable without fetching message history.
    drop(app.on_event(Event::Unread(id.clone(), 1)));
    assert!(app.account_has_attention());
    let chat = app.conv(&id).unwrap().clone();
    let request = app.req();
    app.attention_snapshot(
        request,
        &[ConvSummary {
            unread_count: 0,
            ..chat.clone()
        }],
    );
    app.inbox.data = Some(vec![ConvSummary {
        unread_count: 0,
        ..chat
    }]);
    assert!(!app.account_has_attention());
}

#[test]
fn optimistic_mark_unread_does_not_turn_loaded_plain_messages_into_mention_badges() {
    let (mut app, id) = app(NotificationMode::Mentions);
    app.threads.insert(id.clone(), Thread::default());
    app.threads.get_mut(&id).unwrap().msgs.data = Some(vec![message(11, "ordinary text")]);
    app.conv_mut(&id).unwrap().max_id = 11;
    drop(app.set_read_marker(id.clone(), ReadMarker::Unread(11)));
    assert!(
        app.conv(&id).unwrap().unread_count > 0,
        "legacy count estimates total loaded messages"
    );
    assert!(app.chat_has_unread(app.conv(&id).unwrap()));
    assert!(!app.account_has_attention());
    app.threads.get_mut(&id).unwrap().msgs.data = Some(vec![message(11, "for @me")]);
    assert!(app.account_has_attention());
    drop(app.set_read_marker(id.clone(), ReadMarker::Read(11)));
    assert!(!app.account_has_attention());
}

#[test]
fn live_attention_is_cleared_by_deletes_remote_reads_and_session_lock() {
    let (mut app, id) = app(NotificationMode::Mentions);
    incoming(&mut app, &id, message(11, "@me"));
    assert!(app.account_has_attention());
    let mut deleted = message(11, "");
    deleted.body = Body::Deleted;
    drop(app.on_event(Event::Changed(id.clone(), deleted)));
    assert!(!app.account_has_attention());
    incoming(&mut app, &id, message(12, "@me"));
    assert!(app.account_has_attention());
    drop(app.on_event(Event::UnreadTotal(id.clone(), Some(0))));
    assert!(!app.account_has_attention());
    incoming(&mut app, &id, message(13, "@me"));
    assert!(app.account_has_attention());
    drop(app.update(Msg::Lock));
    assert!(!app.account_has_attention());
    assert!(app.attention.live.is_empty());
}

#[test]
fn expired_or_deleted_mentions_do_not_keep_an_ordinary_unread_chat_orange() {
    for expired in [true, false] {
        let (mut app, id) = app(NotificationMode::Mentions);
        app.threads.entry(id.clone()).or_default().msgs.data = Some(vec![]);
        let mut mention = message(11, "@me");
        if expired { mention.explode = Some(i64::MAX); }
        incoming(&mut app, &id, mention);
        incoming(&mut app, &id, message(12, "ordinary text"));
        drop(app.on_event(Event::Unread(id.clone(), 0)));
        drop(app.on_event(Event::UnreadTotal(id.clone(), Some(1))));
        assert!(app.account_has_attention());

        if expired {
            app.threads.get_mut(&id).unwrap().msgs.data.as_mut().unwrap()[0].explode = Some(1);
            drop(app.update(Msg::Tick));
            assert!(matches!(app.msg(&id, 11).unwrap().body, Body::Exploded { .. }));
        } else {
            drop(app.load_thread(id.clone()));
            let old = app.threads[&id].msgs.in_flight.unwrap();
            drop(app.load_thread(id.clone()));
            let gone = ChatMessage { body: Body::Deleted, ..message(11, "") };
            drop(app.on_data(Data::Thread(id.clone(), old, Ok((vec![gone], None)))));
            assert!(app.threads[&id].msgs.loading(), "a stale page only supplies the deletion");
            assert_eq!(app.msg(&id, 11).unwrap().body, Body::Deleted);
        }

        let chat = app.conv(&id).unwrap();
        assert!(app.chat_has_unread(chat));
        assert_eq!((chat.unread_count, chat.unread_total), (0, Some(1)));
        assert!(!app.chat_has_attention(chat), "expired={expired}");
        assert!(!app.account_has_attention());
    }
}

#[test]
fn expired_mentions_in_unopened_chats_do_not_keep_ordinary_unread_orange() {
    let (mut app, id) = app(NotificationMode::Mentions);
    let mut mention = message(11, "@me");
    mention.explode = Some(1);
    incoming(&mut app, &id, mention);
    incoming(&mut app, &id, message(12, "ordinary unread"));
    drop(app.on_event(Event::Unread(id.clone(), 0)));
    drop(app.on_event(Event::UnreadTotal(id.clone(), Some(1))));
    drop(app.update(Msg::Tick));
    assert!(!app.threads.contains_key(&id));
    assert!(app.chat_has_unread(app.conv(&id).unwrap()));
    assert!(!app.chat_has_attention(app.conv(&id).unwrap()));
    assert!(!app.account_has_attention());
}

#[test]
fn live_mention_deadlines_expire_without_a_loaded_thread_or_a_badge_push() {
    let (mut app, id) = app(NotificationMode::Mentions);
    let mut mention = message(11, "@me");
    mention.explode = Some(crate::view::now_ms() + 60_000);
    incoming(&mut app, &id, mention);
    incoming(&mut app, &id, message(12, "ordinary unread"));
    drop(app.on_event(Event::Unread(id.clone(), 1)));
    drop(app.on_event(Event::UnreadTotal(id.clone(), Some(2))));
    assert!(app.account_has_attention() && app.has_expiring_attention());
    app.attention.live.get_mut(&id).unwrap().mentions.get_mut(&11).unwrap().2 = Some(1);
    drop(app.update(Msg::Tick));
    assert!(!app.threads.contains_key(&id));
    assert!(!app.has_expiring_attention());
    assert!(app.chat_has_unread(app.conv(&id).unwrap()));
    assert!(!app.account_has_attention(), "an old desktop count cannot revive expired mention evidence");
}

#[test]
fn retiring_a_live_mention_preserves_unrelated_unread_evidence_before_a_badge_arrives() {
    let (mut app, id) = app(NotificationMode::Mentions);
    let other = ConvId("other".into());
    let mut second = app.conv(&id).unwrap().clone();
    second.id = other.clone();
    app.inbox.data.as_mut().unwrap().push(second);
    app.conv_mut(&id).unwrap().unread_total = None;
    incoming(&mut app, &id, message(11, "ordinary text"));
    incoming(&mut app, &id, message(12, "@me"));
    incoming(&mut app, &id, message(13, "@me"));
    incoming(&mut app, &other, message(13, "@me"));
    app.purge_deleted(&id, 13);
    assert!(app.chat_has_attention(app.conv(&id).unwrap()), "the earlier mention is still unread");
    app.purge_exploded(&id, 12);
    assert!(!app.chat_has_attention(app.conv(&id).unwrap()));
    assert!(app.chat_has_unread(app.conv(&id).unwrap()), "ordinary live evidence still makes the title bold");
    assert!(app.chat_has_attention(app.conv(&other).unwrap()), "same message id in another chat");
    drop(app.on_event(Event::UnreadTotal(id.clone(), Some(0))));
    assert!(!app.chat_has_unread(app.conv(&id).unwrap()));
}

#[test]
fn badge_refresh_cannot_restore_an_expired_mention_or_be_starved_by_duplicate_expiry() {
    let (mut app, id) = app(NotificationMode::AnyActivity);
    incoming(&mut app, &id, message(11, "@me"));
    let mut policy = app.conv(&id).unwrap().clone();
    policy.notifications.desktop = NotificationMode::Mentions;
    policy.unread_total = Some(2);
    app.apply_summary(policy);
    drop(app.refresh_attention());
    let old = app.attention.request.unwrap();

    app.purge_exploded(&id, 11);
    let count = |desktop, total| kbcore::client::UnreadBadge { conv: id.0.clone(), desktop, total: Some(total) };
    drop(app.attention_done(old, Ok(vec![count(1, 2)])));
    assert!(!app.account_has_attention());
    assert!(app.attention.invalid_badges.contains_key(&id), "retry the pre-expiry request");
    assert_eq!(app.attention.request, Some(old), "the stale query retains its bounded retry timer");

    drop(app.attention_retry(old));
    let fresh = app.attention.request.unwrap();
    assert!(fresh > old);
    app.purge_exploded(&id, 11);
    drop(app.attention_done(fresh, Ok(vec![count(0, 1)])));
    assert_eq!(app.conv(&id).unwrap().unread_total, Some(1));
    assert!(app.attention.invalid_badges.is_empty() && app.attention.request.is_none());
}

#[test]
fn scheduled_receipts_are_mentions_and_never_or_mute_still_suppress_orange_attention() {
    let (mut app, id) = app(NotificationMode::Mentions);
    app.schedules
        .receipts
        .push(crate::scheduled::ScheduledReceipt {
            id: [1; 16],
            conv: id.0.clone(),
            message_id: 11,
            sent_at_ms: 10,
            scheduled_at_ms: 10,
            notified: true,
        });
    assert!(app.chat_has_unread(app.conv(&id).unwrap()));
    assert!(app.account_has_attention());
    app.conv_mut(&id).unwrap().notifications.desktop = NotificationMode::Never;
    assert!(!app.account_has_attention());
    assert!(app.chat_has_unread(app.conv(&id).unwrap()));
    app.conv_mut(&id).unwrap().notifications.desktop = NotificationMode::AnyActivity;
    app.conv_mut(&id).unwrap().muted = true;
    assert!(!app.account_has_attention());
}

#[test]
fn a_remote_zero_clears_the_dot_even_if_loaded_history_precedes_the_next_marker_summary() {
    let (mut app, id) = app(NotificationMode::Mentions);
    app.threads.insert(id.clone(), Thread::default());
    app.threads.get_mut(&id).unwrap().msgs.data = Some(vec![message(11, "for @me")]);
    app.conv_mut(&id).unwrap().unread_total = Some(1);
    assert!(app.account_has_attention());
    drop(app.on_event(Event::UnreadTotal(id.clone(), Some(0))));
    assert!(!app.chat_has_unread(app.conv(&id).unwrap()));
    assert!(!app.account_has_attention());
}

#[test]
fn a_snapshot_requested_before_a_live_mention_cannot_clear_that_mentions_attention() {
    let (mut app, id) = app(NotificationMode::Mentions);
    let request = app.req();
    let stale = app.conv(&id).unwrap().clone();
    incoming(
        &mut app,
        &id,
        message(11, "@me new message during inbox load"),
    );
    app.attention_snapshot(request, &[stale]);
    assert!(app.account_has_attention());
}

#[test]
fn metadata_refresh_never_overwrites_a_newer_badge_push_or_new_policy() {
    let (mut app, id) = app(NotificationMode::Mentions);
    let chat = app.conv_mut(&id).unwrap();
    chat.unread_total = Some(8);
    chat.unread_count = 1;
    app.attention.refresh = true;
    drop(app.refresh_attention());
    let request = app.attention.request.unwrap();
    drop(app.on_event(Event::Unread(id.clone(), 2)));
    drop(app.attention_done(request, Ok(vec![])));
    assert_eq!(app.conv(&id).unwrap().unread_count, 2);
    assert!(app.account_has_attention());
    app.attention.refresh = true;
    drop(app.refresh_attention());
    let request = app.attention.request.unwrap();
    let mut changed = app.conv(&id).unwrap().clone();
    changed.notifications.channel_wide = true;
    app.apply_summary(changed);
    drop(app.attention_done(
        request,
        Ok(vec![kbcore::client::UnreadBadge {
            conv: id.0.clone(),
            desktop: 5,
            total: Some(9),
        }]),
    ));
    assert_eq!(app.conv(&id).unwrap().unread_count, 2);
    assert!(app.attention.invalid_badges.contains_key(&id));
}

#[test]
fn a_complete_metadata_refresh_clears_absent_conversations_without_fetching_history() {
    let (mut app, id) = app(NotificationMode::Mentions);
    let chat = app.conv_mut(&id).unwrap();
    chat.unread_total = Some(8);
    chat.unread_count = 2;
    app.attention.refresh = true;
    drop(app.refresh_attention());
    let request = app.attention.request.unwrap();
    drop(app.attention_done(request, Ok(vec![])));
    assert_eq!(app.conv(&id).unwrap().unread_total, Some(0));
    assert_eq!(app.conv(&id).unwrap().unread_count, 0);
    assert!(!app.account_has_attention());
    assert!(
        app.threads.is_empty(),
        "the metadata refresh never loads thread windows"
    );
}

#[test]
fn muted_unread_markers_survive_omitted_badges_until_a_fresh_read_summary() {
    for mode in [NotificationMode::AnyActivity, NotificationMode::Mentions, NotificationMode::Never] {
        let (mut app, id) = app(mode);
        let mut summary = app.conv(&id).unwrap().clone();
        summary.muted = true;
        summary.read_upto = 10;
        summary.max_id = 18;
        summary.unread = true;
        summary.unread_total = Some(8);
        app.apply_summary(summary);
        app.attention.refresh = true;
        drop(app.refresh_attention());
        let request = app.attention.request.unwrap();
        // The real full-unread RPC omits muted chats instead of reporting their
        // unread-history total. Absence establishes zero badges, not a read marker.
        drop(app.attention_done(request, Ok(vec![])));
        let chat = app.conv(&id).unwrap();
        assert_eq!((chat.read_upto, chat.max_id, chat.unread_total), (10, 18, Some(0)));
        assert!(chat.unread && app.chat_has_unread(chat));
        assert!(!app.chat_has_attention(chat) && !app.account_has_attention());
        assert!(app.threads.is_empty(), "the unread title does not require opening the chat");

        let mut read = chat.clone();
        read.read_upto = 18;
        read.unread = false;
        app.apply_summary(read);
        assert!(!app.chat_has_unread(app.conv(&id).unwrap()), "fresh marker confirmation clears bold");
    }
}

#[test]
fn zero_badges_clear_attention_without_overriding_the_title_read_marker() {
    let (mut app, id) = app(NotificationMode::AnyActivity);
    let chat = app.conv_mut(&id).unwrap();
    chat.read_upto = 10;
    chat.max_id = 18;
    chat.unread = true;
    chat.unread_count = 1;
    chat.unread_total = Some(1);
    assert!(app.account_has_attention());
    drop(app.on_event(Event::UnreadTotal(id.clone(), Some(0))));
    assert!(app.chat_has_unread(app.conv(&id).unwrap()));
    assert!(!app.account_has_attention(), "badge zero still settles orange before the next marker");
}

fn invalidated_unloaded_mentions() -> (App, ConvId, u64) {
    let (mut app, id) = app(NotificationMode::AnyActivity);
    let chat = app.conv_mut(&id).unwrap();
    (chat.unread, chat.unread_count, chat.unread_total, chat.max_id) = (true, 8, Some(8), 18);
    let mut changed = chat.clone();
    changed.notifications.desktop = NotificationMode::Mentions;
    app.apply_summary(changed);
    drop(app.refresh_attention());
    let request = app.attention.request.unwrap();
    assert!(!app.account_has_attention());
    assert!(app.threads.is_empty(), "the qualifying mention is outside loaded history");
    (app, id, request)
}

#[test]
fn failed_attention_refresh_retries_later_without_an_update_feedback_loop() {
    let (mut app, id, request) = invalidated_unloaded_mentions();
    let retry = app.on_data(Data::Attention(request, Err(BackendError("temporary failure".into()))));
    assert_eq!(retry.units(), 1, "one session-scoped deferred callback");
    assert_eq!(app.attention.request, Some(request));
    for _ in 0..10 {
        assert_eq!(app.refresh_attention().units(), 0, "ordinary updates must not hot-loop");
    }
    assert_eq!(app.attention_retry(request + 1).units(), 0);
    drop(app.on_data(Data::AttentionRetry(request)));
    let fresh = app.attention.request.unwrap();
    assert!(fresh > request);
    drop(app.on_data(Data::Attention(fresh, Ok(vec![kbcore::client::UnreadBadge {
        conv: id.0.clone(), desktop: 1, total: Some(8),
    }]))));
    assert!(app.account_has_attention(), "the unloaded unread mention becomes visible again");
    assert!(app.attention.request.is_none());
    assert_eq!(app.attention.failures, 0);
    assert_eq!(app.attention_retry(request).units(), 0);
}

#[test]
fn persistent_attention_errors_keep_one_deferred_request_and_cap_backoff() {
    let (mut app, id, mut request) = invalidated_unloaded_mentions();
    for failure in 1..=12 {
        assert_eq!(app.attention_done(request, Err(BackendError("offline".into()))).units(), 1);
        assert_eq!(app.attention.failures, failure.min(5));
        assert_eq!(app.refresh_attention().units(), 0);
        drop(app.attention_retry(request));
        let fresh = app.attention.request.unwrap();
        assert!(fresh > request);
        assert_eq!(app.attention_retry(request).units(), 0, "a used timer cannot start another query");
        request = fresh;
    }
    let mut policy = app.conv(&id).unwrap().clone();
    policy.notifications.channel_wide = true;
    app.apply_summary(policy);
    assert_eq!(app.attention.failures, 0, "a fresh user policy change resets backoff");
}

#[test]
fn authoritative_badges_full_inbox_and_departures_retire_attention_retries() {
    for resolution in ["badge", "inbox", "left"] {
        let (mut app, id, request) = invalidated_unloaded_mentions();
        drop(app.attention_done(request, Err(BackendError("temporary failure".into()))));
        match resolution {
            "badge" => drop(app.on_event(Event::Unread(id.clone(), 1))),
            "inbox" => {
                drop(app.load_inbox());
                let inbox = app.inbox.in_flight.unwrap();
                let mut summary = app.conv(&id).unwrap().clone();
                summary.unread_count = 1;
                drop(app.on_data(Data::Inbox(inbox, Ok(vec![summary]))));
            }
            "left" => app.remove_inbox_chat(&id),
            _ => unreachable!(),
        }
        assert_eq!(app.attention_retry(request).units(), 0, "{resolution}");
        assert!(app.attention.request.is_none(), "{resolution}");
        assert!(!app.attention.refresh, "{resolution}");
        assert!(app.attention.invalid_badges.is_empty(), "{resolution}");
        assert_eq!(app.attention.failures, 0);
    }
}

#[test]
fn an_older_inbox_omission_cannot_cancel_attention_for_a_newer_pending_summary() {
    let (mut app, id, request) = invalidated_unloaded_mentions();
    drop(app.attention_done(request, Err(BackendError("temporary failure".into()))));
    drop(app.load_inbox());
    let inbox = app.inbox.in_flight.unwrap();
    let mut policy = app.conv(&id).unwrap().clone();
    policy.notifications.channel_wide = true;
    app.apply_summary(policy);
    assert_eq!(app.inbox.pending.len(), 1);
    drop(app.on_data(Data::Inbox(inbox, Ok(vec![]))));
    assert!(app.conv(&id).is_some(), "the newer pending conversation survived the snapshot");
    assert!(app.attention.invalid_badges.contains_key(&id));
    assert_eq!(app.attention.request, Some(request));
    drop(app.attention_retry(request));
    let fresh = app.attention.request.unwrap();
    assert!(fresh > inbox);
    drop(app.attention_done(fresh, Ok(vec![kbcore::client::UnreadBadge {
        conv: id.0.clone(), desktop: 1, total: Some(8),
    }])));
    assert!(app.account_has_attention());
}

#[test]
fn a_live_message_fencing_old_attention_counts_defers_only_unresolved_badges() {
    let (mut app, id, request) = invalidated_unloaded_mentions();
    incoming(&mut app, &id, message(19, "ordinary message while badge counts load"));
    let count = kbcore::client::UnreadBadge { conv: id.0.clone(), desktop: 1, total: Some(9) };
    assert_eq!(app.attention_done(request, Ok(vec![count.clone()])).units(), 1,
        "the fenced snapshot leaves a deferred retry instead of a permanent invalidation");
    assert!(app.attention.invalid_badges.contains_key(&id));
    assert!(!app.account_has_attention());
    drop(app.attention_retry(request));
    let fresh = app.attention.request.unwrap();
    drop(app.attention_done(fresh, Ok(vec![count])));
    assert!(app.account_has_attention());
    assert!(app.attention.invalid_badges.is_empty());
}

#[test]
fn irrelevant_unloaded_mention_expiries_do_not_query_or_accumulate_tombstones() {
    for policy in ["muted", "never", "zero"] {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        let (mut app, _) = App::new(Handle(backend.clone()));
        drop(app.enter_main(Account { username: "me".into() }));
        let id = ConvId("unopened".into());
        let mut chat = super::super::tests::summary(&id);
        chat.notifications.desktop = if policy == "never" { NotificationMode::Never } else { NotificationMode::Mentions };
        chat.muted = policy == "muted";
        chat.unread_count = u32::from(policy != "zero");
        chat.unread_total = Some(500);
        app.inbox.data = Some(vec![chat]);
        let before = backend.unread_badge_requests();
        for n in 11..500 {
            let mention = ChatMessage { explode: Some(i64::MAX), ..message(n, "@me") };
            incoming(&mut app, &id, mention);
            app.attention.live.get_mut(&id).unwrap().mentions.get_mut(&n).unwrap().2 = Some(1);
            drop(app.update(Msg::Tick));
        }
        assert_eq!(backend.unread_badge_requests(), before, "{policy}");
        assert!(app.exploded.is_empty(), "attention-only expiries need no permanent IDs: {policy}");
        assert!(app.attention.live[&id].mentions.is_empty());
        assert!(app.attention.request.is_none());
    }
}

#[test]
fn successful_badge_refreshes_coalesce_staggered_expiries() {
    let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
    let (mut app, _) = App::new(Handle(backend.clone()));
    drop(app.enter_main(Account { username: "me".into() }));
    let id = ConvId("unopened".into());
    let mut chat = super::super::tests::summary(&id);
    chat.notifications.desktop = NotificationMode::Mentions;
    chat.unread_total = Some(10);
    app.inbox.data = Some(vec![chat]);
    let expire = |app: &mut App, n| {
        incoming(app, &id, ChatMessage { explode: Some(i64::MAX), ..message(n, "@me") });
        app.attention.live.get_mut(&id).unwrap().mentions.get_mut(&n).unwrap().2 = Some(1);
        drop(app.update(Msg::Tick));
    };
    drop(app.on_event(Event::Unread(id.clone(), 1)));
    expire(&mut app, 11);
    assert_eq!(backend.unread_badge_requests(), 1);
    let first = app.attention.request.unwrap();
    drop(app.attention_done(first, Ok(vec![kbcore::client::UnreadBadge {
        conv: id.0.clone(), desktop: 0, total: Some(9),
    }])));
    // A real positive badge supersedes the refresh's pending zero. Later expiries
    // arrive without another badge push, so they must share the same cooldown timer.
    drop(app.on_event(Event::Unread(id.clone(), 1)));
    expire(&mut app, 12);
    let timer = app.attention.request.unwrap();
    for n in 13..20 { expire(&mut app, n); }
    assert_eq!(app.attention.request, Some(timer), "one callback owns the cooldown");
    assert_eq!(backend.unread_badge_requests(), 1, "successful queries also have a bounded rate");
    assert!(app.exploded.is_empty());
    app.attention.cooldown = Some(Instant::now() - Duration::from_secs(1));
    drop(app.attention_retry(timer));
    assert_eq!(backend.unread_badge_requests(), 2);
    assert_ne!(app.attention.request, Some(timer));
    assert_eq!(app.attention_retry(timer).units(), 0);
}

#[test]
fn attention_expiry_preserves_inflight_page_guards_and_retires_preview_decodes() {
    use super::super::attach::{AttachData, Preview};
    for loading_thread in [false, true] {
        let (mut app, id) = app(NotificationMode::Mentions);
        let original = ChatMessage { explode: Some(i64::MAX), ..message(11, "@me") };
        incoming(&mut app, &id, original.clone());
        let request = if loading_thread {
            drop(app.load_thread(id.clone()));
            app.threads[&id].msgs.in_flight
        } else { None };
        app.files.previews.insert((id.clone(), 11), Preview::Loading);
        app.attention.live.get_mut(&id).unwrap().mentions.get_mut(&11).unwrap().2 = Some(1);
        drop(app.update(Msg::Tick));
        assert_eq!(app.exploded.contains(&(id.clone(), 11)), loading_thread);
        assert!(!app.files.previews.contains_key(&(id.clone(), 11)));
        drop(app.on_attach_data(AttachData::Preview(id.clone(), 11, Ok(Image {
            width: 1, height: 1, rgba: vec![0; 4],
        }))));
        assert!(!app.files.previews.contains_key(&(id.clone(), 11)), "an old decode is ignored");
        if let Some(request) = request {
            drop(app.on_data(Data::Thread(id.clone(), request, Ok((vec![original], None)))));
            assert!(matches!(app.msg(&id, 11).unwrap().body, Body::Exploded { .. }), "an older page cannot restore text");
        }
    }
}


#[test]
fn mentions_expiring_before_initial_inbox_completion_invalidate_pending_desktop_counts() {
    for (summary_count, pushed_count, refresh) in [(1, None, true), (0, Some(1), true), (1, Some(0), false)] {
        let (mut app, id) = app(NotificationMode::Mentions);
        let mut summary = app.inbox.data.take().unwrap().pop().unwrap();
        summary.unread_count = summary_count;
        drop(app.load_inbox());
        let inbox = app.inbox.in_flight.unwrap();
        app.apply_summary(summary);
        if let Some(count) = pushed_count { drop(app.on_event(Event::Unread(id.clone(), count))); }
        drop(app.on_event(Event::UnreadTotal(id.clone(), Some(2))));
        incoming(&mut app, &id, ChatMessage { explode: Some(i64::MAX), ..message(11, "hello @me") });
        incoming(&mut app, &id, message(12, "ordinary unread"));
        app.attention.live.get_mut(&id).unwrap().mentions.get_mut(&11).unwrap().2 = Some(1);
        drop(app.update(Msg::Tick));
        assert_eq!(app.attention.invalid_badges.contains_key(&id), refresh);
        assert_eq!(app.attention.request.is_some(), refresh);
        assert!(app.inbox.data.is_none(), "the metadata and counts are still pending");

        // The older snapshot omits the new conversation; its verified pending row and
        // count-only pushes merge only now, after the mention's local expiry.
        drop(app.update(Msg::Data(app.generation, Box::new(Data::Inbox(inbox, Ok(vec![]))))));
        let chat = app.conv(&id).unwrap();
        assert_eq!(chat.unread_count, pushed_count.unwrap_or(summary_count));
        assert_eq!(chat.unread_total, Some(2));
        assert!(app.chat_has_unread(chat));
        assert!(!app.account_has_attention(), "pending stale counts must not restore the orange indicator");
        if refresh {
            let request = app.attention.request.unwrap();
            drop(app.attention_done(request, Ok(vec![kbcore::client::UnreadBadge {
                conv: id.0.clone(), desktop: 0, total: Some(1),
            }])));
            assert!(app.attention.invalid_badges.is_empty());
            assert_eq!(app.conv(&id).unwrap().unread_total, Some(1));
            assert!(app.chat_has_unread(app.conv(&id).unwrap()));
            assert!(!app.account_has_attention());
        }
    }
}
