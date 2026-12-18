//! Profile follower/following navigation uses the same avatar preferences as chat.
use super::*;
use iced::widget::column;

impl App {
    pub(super) fn profile_follow_counts_view<'a>(&'a self, profile: &'a ProfilePanel) -> El<'a> {
        let p = self.pal();
        let follow_button = |direction, count: Option<u32>, label: &str| {
            let label = count.map_or_else(|| label.to_owned(), |count| format!("{count} {label}"));
            button(t(label, 13.0, style::SEMIBOLD, p.blue_dark))
                .padding([6, 10])
                .style(style::btn(p, Btn::Secondary))
                .on_press_maybe((!profile.busy).then_some(Msg::People(PeopleMsg::Follows(
                    ProfileFollowMsg::Open(profile.context, direction),
                ))))
        };
        let counts = profile.follows.counts;
        let mut column = column![
            row![
                follow_button(
                    FollowDirection::Followers,
                    counts.map(|counts| counts.followers),
                    "followers"
                ),
                follow_button(
                    FollowDirection::Following,
                    counts.map(|counts| counts.following),
                    "following"
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
        ]
        .spacing(4)
        .align_x(Alignment::Center);
        if profile.follows.loading {
            column = column.push(t(
                "Loading follow counts…",
                11.0,
                style::REGULAR,
                p.black_50,
            ));
        } else if profile.follows.error.is_some() {
            column = column.push(
                row![
                    t(
                        "Follow counts unavailable",
                        11.0,
                        style::REGULAR,
                        p.black_50
                    ),
                    button(t("Retry", 11.0, style::SEMIBOLD, p.blue_dark))
                        .padding(0)
                        .style(style::plain(None))
                        .on_press(Msg::People(PeopleMsg::Follows(
                            ProfileFollowMsg::RetryCounts(profile.context)
                        ))),
                ]
                .spacing(8),
            );
        }
        column.into()
    }

    pub(super) fn profile_follow_list_view<'a>(&'a self, profile: &'a ProfilePanel) -> El<'a> {
        let p = self.pal();
        let list = profile
            .follows
            .list
            .as_ref()
            .expect("profile list view needs a list");
        let direction = match list.direction {
            FollowDirection::Followers => "Followers",
            FollowDirection::Following => "Following",
        };
        let message = |message| Msg::People(PeopleMsg::Follows(message));
        let mut body = Column::new().spacing(4).width(Fill);
        if let Some(users) = &list.users {
            if users.is_empty() {
                body = body.push(t(
                    format!("No {} yet.", direction.to_ascii_lowercase()),
                    14.0,
                    style::REGULAR,
                    p.black_50,
                ));
            }
            for user in list.visible() {
                let mut name = column![t(
                    format!("@{}", user.username),
                    14.0,
                    style::SEMIBOLD,
                    p.black
                )]
                .spacing(2);
                if !user.full_name.is_empty() {
                    name = name.push(t(user.full_name.as_str(), 12.0, style::REGULAR, p.black_50));
                }
                body = body.push(
                    button(
                        row![self.avatar(&user.username, 36.0, false), name.width(Fill)]
                            .spacing(12)
                            .align_y(Alignment::Center),
                    )
                    .width(Fill)
                    .padding([7, 10])
                    .style(style::btn(p, Btn::Secondary))
                    .on_press(message(ProfileFollowMsg::Select(
                        profile.context,
                        list.request,
                        user.username.clone(),
                    ))),
                );
            }
            if !users.is_empty() {
                let previous = list.offset.saturating_sub(FOLLOW_PAGE_SIZE);
                let next = list.offset.saturating_add(FOLLOW_PAGE_SIZE);
                body = body.push(
                    row![
                        button(t("Previous", 12.0, style::SEMIBOLD, p.blue_dark))
                            .style(style::btn(p, Btn::Secondary))
                            .on_press_maybe((list.offset > 0).then_some(message(
                                ProfileFollowMsg::Page(profile.context, list.request, previous)
                            ))),
                        t(
                            format!(
                                "{}–{} of {}",
                                list.offset + 1,
                                users.len().min(next),
                                users.len()
                            ),
                            12.0,
                            style::REGULAR,
                            p.black_50
                        )
                        .width(Fill)
                        .align_x(Alignment::Center),
                        button(t("Next", 12.0, style::SEMIBOLD, p.blue_dark))
                            .style(style::btn(p, Btn::Secondary))
                            .on_press_maybe((next < users.len()).then_some(message(
                                ProfileFollowMsg::Page(profile.context, list.request, next)
                            ))),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                );
            }
        } else if let Some(error) = &list.error {
            body = body
                .push(t(
                    format!("Couldn't load this list: {error}"),
                    13.0,
                    style::REGULAR,
                    p.red_dark,
                ))
                .push(
                    button(t("Retry", 13.0, style::SEMIBOLD, p.blue_dark))
                        .style(style::btn(p, Btn::Secondary))
                        .on_press(message(ProfileFollowMsg::RetryList(
                            profile.context,
                            list.request,
                        ))),
                );
        } else {
            body = body.push(t("Loading…", 14.0, style::REGULAR, p.black_50));
        }
        column![
            row![
                self.avatar(&profile.username, 40.0, false),
                column![
                    t(direction, 20.0, style::BOLD, p.black),
                    t(
                        format!("@{}", profile.username),
                        13.0,
                        style::REGULAR,
                        p.black_50
                    ),
                ]
                .spacing(2)
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            container(thin_scroll(scrollable(body).id(FOLLOW_LIST_ID), p).height(Length::Shrink)).max_height(360),
            row![
                button(t("Back", 14.0, style::SEMIBOLD, p.blue_dark))
                    .style(style::btn(p, Btn::Secondary))
                    .on_press(message(ProfileFollowMsg::Back(profile.context))),
                space::horizontal(),
                button(t("Close", 14.0, style::SEMIBOLD, p.blue_dark))
                    .style(style::btn(p, Btn::Secondary))
                    .on_press(Msg::People(PeopleMsg::CloseProfile)),
            ]
            .spacing(8),
        ]
        .spacing(16)
        .width(480)
        .into()
    }
}
