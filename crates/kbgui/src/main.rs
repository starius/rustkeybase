mod app;
mod backend;
mod launch;
mod markdown;
mod mock;
mod real;
mod style;
mod teams;
mod view;

use std::sync::Arc;

use app::App;
use backend::Handle;

fn main() -> iced::Result {
    // The in-memory fake is for UI work: RUSTKEYBASE_MOCK=1 (or =locked).
    let backend = if std::env::var_os("RUSTKEYBASE_MOCK").is_some() {
        Handle(Arc::new(mock::MockBackend::new()))
    } else {
        Handle(Arc::new(real::RealBackend::new()))
    };
    let mut a = iced::application(move || App::new(backend.clone()), App::update, App::view)
        .title(|_: &App| "Keybase".to_string())
        .subscription(App::subscription)
        .theme(|app: &App| if app.dark { iced::Theme::Dark } else { iced::Theme::Light })
        .default_font(style::REGULAR)
        .window_size((1100.0, 720.0));
    for f in style::FONTS {
        a = a.font(f);
    }
    for f in extra_fonts() {
        a = a.font(f);
    }
    a.run()
}

/// Fonts from the directories in RUSTKEYBASE_EXTRA_FONTS (colon-separated),
/// e.g. a color emoji font set by the nix wrapper.
fn extra_fonts() -> Vec<Vec<u8>> {
    let Some(dirs) = std::env::var_os("RUSTKEYBASE_EXTRA_FONTS") else { return Vec::new() };
    std::env::split_paths(&dirs)
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flatten()
        .filter_map(|e| {
            let path = e.ok()?.path();
            let ext = path.extension()?.to_str()?.to_ascii_lowercase();
            matches!(ext.as_str(), "ttf" | "otf").then(|| std::fs::read(path).ok())?
        })
        .collect()
}
