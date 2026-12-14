mod app;
mod backend;
mod mock;
mod style;
mod view;

use std::sync::Arc;

// The real backend (kbcore::client) will replace the mock.
use kbcore as _;

use app::App;
use backend::Handle;

fn main() -> iced::Result {
    let backend = Handle(Arc::new(mock::MockBackend::new()));
    let mut a = iced::application(move || App::new(backend.clone()), App::update, App::view)
        .title(|_: &App| "Keybase".to_string())
        .subscription(App::subscription)
        .theme(|app: &App| if app.dark { iced::Theme::Dark } else { iced::Theme::Light })
        .default_font(style::REGULAR)
        .window_size((1100.0, 720.0));
    for f in style::FONTS {
        a = a.font(f);
    }
    a.run()
}
