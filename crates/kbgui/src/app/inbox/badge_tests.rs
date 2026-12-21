use super::*;

fn app(count: u32) -> (App, ConvSummary) {
    let mut app = super::super::tests::app();
    drop(app.enter_main(Account { username: "me".into() }));
    app.foreground = false;
    app.notify = Some(NotifyLevel::Off);
    let mut chat = super::super::tests::summary(&ConvId("badges".into()));
    chat.notifications.desktop = NotificationMode::Mentions;
    chat.max_id = 20;
    chat.read_upto = 10;
    chat.unread = count > 0;
    chat.unread_count = count;
    chat.unread_total = Some(count);
    app.inbox.data = Some(vec![chat.clone()]);
    (app, chat)
}

fn load(app: &mut App) -> u64 {
    drop(app.load_inbox());
    app.inbox.in_flight.unwrap()
}

fn badges(app: &mut App, id: &ConvId, count: u32, total: Option<u32>) {
    drop(app.on_event(Event::Unread(id.clone(), count)));
    drop(app.on_event(Event::UnreadTotal(id.clone(), total)));
}

#[test]
fn a_late_inbox_keeps_newer_badges_while_titles_follow_the_read_marker() {
    for (old, count, total) in [(0, 3, Some(3)), (4, 0, Some(0)), (4, 2, None)] {
        let (mut app, chat) = app(old);
        let request = load(&mut app);
        badges(&mut app, &chat.id, count, total);
        drop(app.on_data(Data::Inbox(request, Ok(vec![chat.clone()]))));
        let shown = app.conv(&chat.id).unwrap();
        assert_eq!((shown.unread_count, shown.unread_total), (count, total));
        assert_eq!(app.chat_has_attention(shown), count > 0);
        assert_eq!(app.account_has_attention(), count > 0);
        // Badge totals can be zero for unread muted history. They retire
        // attention, but only a refreshed read marker clears that title.
        assert_eq!(app.chat_has_unread(shown), chat.unread || count > 0);
        if count == 0 {
            let mut read = shown.clone();
            read.read_upto = read.max_id;
            read.unread = false;
            app.apply_summary(read);
            assert!(!app.chat_has_unread(app.conv(&chat.id).unwrap()));
            assert!(!app.account_has_attention());
        }
    }
}

#[test]
fn count_only_pushes_and_full_summaries_keep_their_delivery_order_without_losing_other_fields() {
    for summary_last in [false, true] {
        let (mut app, chat) = app(0);
        let request = load(&mut app);
        let mut summary = chat.clone();
        summary.headline = Some("new headline".into());
        summary.unread_count = 1;
        summary.unread_total = Some(1);
        if summary_last { badges(&mut app, &chat.id, 3, Some(3)); }
        app.apply_summary(summary);
        if !summary_last { badges(&mut app, &chat.id, 3, Some(3)); }
        drop(app.on_data(Data::Inbox(request, Ok(vec![chat.clone()]))));
        let shown = app.conv(&chat.id).unwrap();
        let expected = if summary_last { 1 } else { 3 };
        assert_eq!((shown.unread_count, shown.unread_total), (expected, Some(expected)));
        assert_eq!(shown.headline.as_deref(), Some("new headline"));
    }
}

#[test]
fn preserving_badges_does_not_promote_optimistic_read_counts_to_server_state() {
    let (mut app, chat) = app(7);
    let request = load(&mut app);
    drop(app.set_read_marker(chat.id.clone(), ReadMarker::Read(20)));
    badges(&mut app, &chat.id, 3, Some(3));
    assert_eq!(app.conv(&chat.id).unwrap().unread_count, 0);
    drop(app.on_data(Data::Inbox(request, Ok(vec![chat.clone()]))));
    let server = app.reads[&chat.id].server;
    assert_eq!((server.read_upto, server.count, server.total), (10, 3, Some(3)));
    let shown = app.conv(&chat.id).unwrap();
    assert_eq!((shown.read_upto, shown.unread_count, shown.unread_total), (20, 0, Some(0)));
    assert!(!app.chat_has_unread(shown));
}

#[test]
fn badge_overrides_belong_only_to_the_current_inbox_request_and_account_session() {
    let (mut app, chat) = app(0);
    let first = load(&mut app);
    badges(&mut app, &chat.id, 1, Some(1));
    let second = load(&mut app);
    badges(&mut app, &chat.id, 2, Some(2));
    drop(app.on_data(Data::Inbox(first, Ok(vec![chat.clone()]))));
    drop(app.on_data(Data::Inbox(second, Ok(vec![chat.clone()]))));
    assert_eq!(app.conv(&chat.id).unwrap().unread_count, 2);
    let third = load(&mut app);
    drop(app.on_data(Data::Inbox(third, Ok(vec![chat.clone()]))));
    assert_eq!(app.conv(&chat.id).unwrap().unread_count, 0);
    let fourth = load(&mut app);
    badges(&mut app, &chat.id, 3, Some(3));
    drop(app.on_data(Data::Inbox(fourth, Err(BackendError("offline".into())))));
    assert_eq!(app.conv(&chat.id).unwrap().unread_count, 3);
    let fifth = load(&mut app);
    drop(app.on_data(Data::Inbox(fifth, Ok(vec![chat.clone()]))));
    assert_eq!(app.conv(&chat.id).unwrap().unread_count, 0);
    drop(app.load_inbox());
    badges(&mut app, &chat.id, 4, Some(4));
    app.end_session();
    drop(app.enter_main(Account { username: "replacement".into() }));
    app.inbox.data = Some(vec![chat.clone()]);
    let last = load(&mut app);
    drop(app.on_data(Data::Inbox(last, Ok(vec![chat.clone()]))));
    assert_eq!(app.conv(&chat.id).unwrap().unread_count, 0);
}

#[test]
fn a_completed_badge_refresh_also_supersedes_an_older_inbox_snapshot() {
    let (mut app, chat) = app(0);
    let mut policy = chat.clone();
    policy.notifications.desktop = NotificationMode::AnyActivity;
    app.apply_summary(policy.clone());
    drop(app.refresh_attention());
    let attention = app.next_req;
    let inbox = load(&mut app);
    drop(app.on_data(Data::Attention(attention, Ok(vec![kbcore::client::UnreadBadge {
        conv: chat.id.0.clone(), desktop: 3, total: Some(3),
    }]))));
    drop(app.on_data(Data::Inbox(inbox, Ok(vec![policy]))));
    let shown = app.conv(&chat.id).unwrap();
    assert_eq!((shown.unread_count, shown.unread_total), (3, Some(3)));
    assert!(app.account_has_attention());
}


#[test]
fn a_new_chat_response_for_an_existing_conversation_supersedes_earlier_badge_pushes() {
    let (mut app, chat) = app(0);
    let request = load(&mut app);
    badges(&mut app, &chat.id, 3, Some(3));
    let mut created = chat.clone();
    created.unread_count = 1;
    created.unread_total = Some(1);
    app.new_chat = Some(NewChat { starting: true, ..Default::default() });
    drop(app.on_data(Data::Started(Ok(created))));
    drop(app.on_data(Data::Inbox(request, Ok(vec![chat.clone()]))));
    let shown = app.conv(&chat.id).unwrap();
    assert_eq!((shown.unread_count, shown.unread_total), (1, Some(1)));
}
