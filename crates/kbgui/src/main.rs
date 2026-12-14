use iced::widget::{column, text};
use iced::{Element, Theme};

#[derive(Default)]
struct App;

impl App {
    fn update(&mut self, _msg: ()) {}
    fn view(&self) -> Element<'_, ()> {
        column![text("rustkeybase"), text(kbcore::version())].into()
    }
}

fn main() -> iced::Result {
    iced::application(App::default, App::update, App::view)
        .title("Keybase")
        .theme(|_: &App| Theme::Light)
        .run()
}
