use super::*;

#[test]
fn the_private_inbox_does_not_merge_public_or_same_name_conversation_records_and_search_reaches_public() {
    let mut app = crate::app::tests::app();
    let mut private = crate::app::tests::summary(&ConvId("private".into()));
    private.name = "same_peer".into();
    private.public = false;
    private.last_ts = 10;
    let mut public = private.clone();
    public.id = ConvId("public".into());
    public.public = true;
    public.last_ts = 30;
    let mut other_private = private.clone();
    other_private.id = ConvId("different-private-history".into());
    other_private.last_ts = 20;
    app.inbox.data = Some(vec![public.clone(), private.clone(), other_private.clone()]);
    app.selected = Some(public.id.clone());
    app.drafts.insert(public.id.clone(), iced::widget::text_editor::Content::with_text(
        "unsent work in an explicitly opened public conversation"));
    for query in ["", "same_peer"] {
        app.filter = query.into();
        let rows = app.inbox.data.as_ref().unwrap();
        let (small, teams) = app.inbox_groups(rows);
        assert!(teams.is_empty());
        // The list is private only; a name search also reaches the public chat.
        let mut expected = vec![other_private.id.clone(), private.id.clone()];
        if !query.is_empty() { expected.insert(0, public.id.clone()); }
        assert_eq!(small.iter().map(|row| row.id.clone()).collect::<Vec<_>>(), expected);
        assert_eq!(app.conv(&public.id), Some(&public), "filtering must not retire a distinct public conversation");
        assert_eq!(app.conv(&private.id), Some(&private));
        assert_eq!(app.conv(&other_private.id), Some(&other_private));
    }
    assert!(app.conv(&public.id).unwrap().public);
    assert_eq!(app.drafts[&public.id].text().trim_end(), "unsent work in an explicitly opened public conversation");
}
