mod app;
mod backend;
mod emoji;
mod icons;
mod launch;
mod libs;
mod markdown;
mod mock;
mod real;
mod selectable;
mod settings;
mod style;
mod teams;
mod view;

use std::sync::Arc;

use app::App;
use backend::Handle;

pub(crate) const APP_NAME: &str = "rustkeybase";
pub(crate) const CLIENT_NOTICE: &str = "An independent, unofficial client for the Keybase service. Not affiliated with or endorsed by Keybase.";

fn main() -> iced::Result {
    // A missing display library would panic inside winit: say what to install instead.
    libs::check_or_exit();
    // The in-memory fake is for UI work: RUSTKEYBASE_MOCK=1 (or =locked).
    let backend = if std::env::var_os("RUSTKEYBASE_MOCK").is_some() {
        Handle(Arc::new(mock::MockBackend::new()))
    } else {
        Handle(Arc::new(real::RealBackend::new()))
    };
    // A daemon owns the main window and the bounded notification popup windows.
    let mut a = iced::daemon(move || App::new(backend.clone()), timed_update, timed_view)
        .title(|app: &App, w: iced::window::Id| {
            if w == app.main_window { APP_NAME.to_string() } else { format!("{APP_NAME} notification") }
        })
        .subscription(App::subscription)
        .theme(|app: &App, _| if app.dark { iced::Theme::Dark } else { iced::Theme::Light })
        .default_font(style::REGULAR);
    for f in style::FONTS {
        a = a.font(f);
    }
    for f in extra_fonts() {
        a = a.font(f);
    }
    let result = a.run();
    settings::flush();
    result
}

/// [`App::update`], timed at debug level (`RUSTKEYBASE_LOG=debug`): the kind of message and how
/// long it took.
fn timed_update(app: &mut App, msg: app::Msg) -> iced::Task<app::Msg> {
    if !kbcore::log::enabled(kbcore::log::Level::Debug) {
        return app.update(msg);
    }
    let kind = msg.kind();
    let start = std::time::Instant::now();
    let task = app.update(msg);
    kbcore::log_debug!("update {kind}: {} us", start.elapsed().as_micros());
    task
}

/// [`App::view`], timed at debug level: how long building the view took and the time since the
/// previous view (while scrolling continuously: the frame time, layout and drawing included).
fn timed_view(app: &App, window: iced::window::Id) -> iced::Element<'_, app::Msg> {
    if window != app.main_window {
        return app.popup_view(window);
    }
    if !kbcore::log::enabled(kbcore::log::Level::Debug) {
        return app.view();
    }
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let start = std::time::Instant::now();
    let el = app.view();
    let end = std::time::Instant::now();
    let since = LAST.lock().unwrap().replace(end).map_or(0, |l| (start - l).as_micros());
    kbcore::log_debug!("view: {} us, {since} us after the previous one", (end - start).as_micros());
    el
}

/// The color emoji font: the built-in Noto Color Emoji ([`style::EMOJI_FONT`]), unless
/// `RUSTKEYBASE_EXTRA_FONTS` (colon-separated directories) is set: then every `.ttf`/`.otf` in
/// those directories instead (set it to an empty value for none).
fn extra_fonts() -> Vec<std::borrow::Cow<'static, [u8]>> {
    match std::env::var_os("RUSTKEYBASE_EXTRA_FONTS") {
        Some(dirs) => fonts_in(std::env::split_paths(&dirs)).into_iter().map(Into::into).collect(),
        None => vec![style::EMOJI_FONT.into()],
    }
}

fn fonts_in(dirs: impl Iterator<Item = std::path::PathBuf>) -> Vec<Vec<u8>> {
    dirs.filter_map(|d| std::fs::read_dir(d).ok())
        .flatten()
        .filter_map(|e| {
            let path = e.ok()?.path();
            let ext = path.extension()?.to_str()?.to_ascii_lowercase();
            matches!(ext.as_str(), "ttf" | "otf").then(|| std::fs::read(path).ok())?
        })
        .collect()
}
