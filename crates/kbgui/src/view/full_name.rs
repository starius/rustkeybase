//! Own real-name control on Settings → Your Account.
use super::*;
use iced::widget::column;

impl App {
    pub(super) fn full_name_settings(&self, p: Pal) -> El<'_> {
        let state = &self.people.full_name;
        let message = |m| self.full_name_message(m);
        let mut content = column![
            t("Real name", 15.0, style::SEMIBOLD, p.black),
            t("Shown on your public Keybase profile.", 13.0, style::REGULAR, p.black_50),
        ].spacing(8);
        if let Some(editor) = &state.editor {
            let token = editor.token;
            let idle = !state.busy;
            let input = text_input("Real name", &editor.value).id(FULL_NAME_INPUT).padding([8, 10]).size(14).style(style::input(p));
            let input = if idle {
                input.on_input(move |value| self.full_name_message(FullNameMsg::Input(token, value)))
                    .on_submit(self.full_name_message(FullNameMsg::Save(token)))
            } else { input };
            content = content.push(input).push(row![
                self.small_btn(if idle { "Save" } else { "Saving…" }, Btn::Primary,
                    idle.then(|| message(FullNameMsg::Save(token)))),
                self.small_btn("Cancel", Btn::Secondary, idle.then(|| message(FullNameMsg::Cancel(token)))),
            ].spacing(8));
        } else if state.loading {
            content = content.push(t("Loading real name…", 13.0, style::REGULAR, p.black_50));
        } else if let Some(name) = &state.current {
            content = content.push(row![
                t(if name.is_empty() { "Not set" } else { name }, 14.0, style::REGULAR, p.black),
                self.small_btn("Edit", Btn::Secondary, Some(message(FullNameMsg::Edit))),
            ].spacing(12).align_y(Alignment::Center));
        } else {
            content = content.push(self.small_btn("Load real name", Btn::Secondary, Some(message(FullNameMsg::Load))));
        }
        if let Some(error) = &state.error {
            content = content.push(t(error, 13.0, style::REGULAR, p.red_dark));
            if state.editor.is_none() && !state.loading {
                content = content.push(self.small_btn("Retry", Btn::Secondary, Some(message(FullNameMsg::Load))));
            }
        }
        container(content).max_width(480).into()
    }
}
