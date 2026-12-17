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
