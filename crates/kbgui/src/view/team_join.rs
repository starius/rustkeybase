use super::*;
use iced::widget::column;

impl App {
    pub(super) fn team_join_view<'a>(&'a self, d: &'a JoinDialog) -> El<'a> {
        let p = self.pal();
        let c = d.context;
        let mut content = column![t("Join a team", 20.0, style::BOLD, p.black)].spacing(12);
        if let Some(o) = &d.outcome {
            let (title, explanation) = match o.state {
                TeamJoinState::Requested => (
                    "Access requested",
                    "If this team exists, its admins have received your request. An admin must approve and provide your keys before you can read its chats.",
                ),
                TeamJoinState::PendingKeys => (
                    "Waiting for team access",
                    "Your request was accepted, but team membership and chat access have not been verified yet. An admin's device may need to come online to provide your keys.",
                ),
                TeamJoinState::Joined => (
                    "Membership verified",
                    "Your team membership and chat access are verified.",
                ),
            };
            content = content.push(t(title, 16.0, style::SEMIBOLD, p.black));
            content = content.push(t(&o.name, 14.0, style::SEMIBOLD, p.black));
            content = content.push(t(explanation, 14.0, style::REGULAR, p.black_50));
            if let Some(error) = &o.verification_error {
                content = content.push(t(
                    format!("Membership could not yet be verified: {error}"),
                    13.0,
                    style::REGULAR,
                    p.red,
                ));
            }
            content = content.push(self.small_btn(
                "Refresh inbox",
                Btn::Secondary,
                (!self.inbox.loading()).then_some(Msg::Join(JoinMsg::Refresh(c))),
            ));
        } else if let Some(preview) = &d.preview {
            content = content.push(t(&preview.name, 18.0, style::BOLD, p.black));
            if preview.invitation {
                content = content.push(t("Invitation details supplied by Keybase; membership is verified after acceptance.", 13.0, style::REGULAR, p.black_50));
                if let Some(inviter) = &preview.inviter {
                    content = content.push(t(
                        format!("Advertised inviter: @{inviter}"),
                        14.0,
                        style::REGULAR,
                        p.black,
                    ));
                }
            } else {
                content = content.push(t("An open team can accept your request; a private team requires an admin's approval. Team keys can arrive later when an admin is online.", 14.0, style::REGULAR, p.black_50));
            }
            let label = if preview.invitation {
                "Accept invitation"
            } else {
                "Request to join"
            };
            content = content.push(
                row![
                    self.small_btn(
                        "Back",
                        Btn::Secondary,
                        Some(Msg::Join(JoinMsg::Back(c, d.request)))
                    ),
                    self.small_btn(
                        label,
                        Btn::Primary,
                        Some(Msg::Join(JoinMsg::Confirm(c, d.request)))
                    ),
                ]
                .spacing(8),
            );
        } else if d.busy {
            content = content.push(t("Checking team access…", 14.0, style::REGULAR, p.black_50));
            content = content.push(t(
                "A submitted request may still be processed if you close this window.",
                12.0,
                style::REGULAR,
                p.black_50,
            ));
        } else {
            content = content.push(t(
                "Enter a team name or paste a modern Keybase invitation link.",
                14.0,
                style::REGULAR,
                p.black_50,
            ));
            let sensitive = d.input.contains("://") || d.input.contains(['#', '+']);
            content = content.push(
                text_input("my_team or https://keybase.io/i/t/…", &d.input)
                    .id(JOIN_INPUT_ID)
                    .on_input(move |s| Msg::Join(JoinMsg::Input(c, Secret::new(s))))
                    .on_submit(Msg::Join(JoinMsg::Prepare(c)))
                    .secure(sensitive)
                    .padding([8, 10])
                    .style(style::input(p)),
            );
            content = content.push(self.small_btn(
                "Continue",
                Btn::Primary,
                (!d.input.trim().is_empty()).then_some(Msg::Join(JoinMsg::Prepare(c))),
            ));
            content = content.push(t("Email, phone and legacy invitation tokens are not supported. An admin can add your Keybase username directly.", 12.0, style::REGULAR, p.black_50));
        }
        if let Some(error) = &d.error {
            content = content.push(t(error, 13.0, style::REGULAR, p.red));
        }
        content = content.push(row![
            space::horizontal(),
            self.small_btn("Close", Btn::Secondary, Some(Msg::Join(JoinMsg::Close(c))))
        ]);
        container(content).max_width(470).into()
    }
}
