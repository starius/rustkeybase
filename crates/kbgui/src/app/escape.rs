//! Escape dismisses the visible interaction through its ordinary Cancel/Close handler.

use super::*;
use crate::teams::InfoTab;

impl App {
    pub(super) fn escape_close_message(&self) -> Option<Msg> {
        if matches!(self.screen, Screen::Main)
            && let Some(close) = self.modal_close_message()
        {
            return Some(close);
        }
        match &self.screen {
            Screen::Revoked(page) if page.confirm => {
                return Some(Msg::Revoked(RevokedMsg::AskForget(
                    page.token, page.nonce, false,
                )));
            }
            Screen::DeviceLink(_) => return Some(Msg::Link(LinkMsg::Cancel)),
            Screen::Signup(page)
                if matches!(page.step, SignupStep::Username | SignupStep::Device) =>
            {
                return Some(Msg::Signup(SignupMsg::Back));
            }
            Screen::Main => {}
            _ => return None,
        }
        // A native Save dialog may still be opening before a fallback picker exists.
        // Its Cancel action also retires the chooser context so late results are ignored.
        if self
            .files
            .picking
            .as_ref()
            .is_some_and(|context| matches!(context.mode, PickMode::Save(..)))
        {
            return Some(Msg::Attach(AttachMsg::Cancel));
        }
        match self.people.tab {
            Tab::Settings => match self.people.section {
                Section::Account if self.people.full_name.editor.is_some() =>
                    Some(self.full_name_message(FullNameMsg::Cancel(self.people.full_name.editor.as_ref().unwrap().token))),
                Section::SignOut if self.confirm_logout => Some(Msg::AskLogout(false)),
                Section::Storage if self.cache_cap_confirm.is_some() => {
                    Some(Msg::Cache(CacheMsg::ConfirmCap(false)))
                }
                _ => None,
            },
            Tab::Chat => {
                if self.all_from_open {
                    return Some(Msg::All(AllMsg::CloseFrom));
                }
                if self.search.as_ref().is_some_and(|search| search.from_open) {
                    return Some(Msg::Search(SearchMsg::CloseFrom));
                }
                if self.explode_menu {
                    return Some(Msg::ExplodeMenu(false));
                }
                let info = self.info.as_ref()?;
                let close = if info.confirm.is_some() {
                    TeamMsg::Ask(None)
                } else if info.tab == InfoTab::Team && info.desc_edit.is_some() {
                    TeamMsg::EditDesc(None)
                } else if info.tab == InfoTab::Settings && info.headline_edit.is_some() {
                    TeamMsg::EditHeadline(None)
                } else {
                    TeamMsg::ToggleInfo
                };
                Some(self.panel_context(info).wrap(Msg::Team(close)))
            }
            _ => None,
        }
    }
}
