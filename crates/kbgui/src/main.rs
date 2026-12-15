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

/// Extra fonts (the color emoji font): every `.ttf`/`.otf` in the directories of
/// `RUSTKEYBASE_EXTRA_FONTS` (colon-separated) when it is set; else in those baked in at build
/// time (`RUSTKEYBASE_DEFAULT_EXTRA_FONTS`, set by the nix build) that exist; else a
/// Noto Color Emoji found in the usual system font directories.
fn extra_fonts() -> Vec<Vec<u8>> {
    if let Some(dirs) = std::env::var_os("RUSTKEYBASE_EXTRA_FONTS") {
        return fonts_in(std::env::split_paths(&dirs));
    }
    if let Some(dirs) = option_env!("RUSTKEYBASE_DEFAULT_EXTRA_FONTS") {
        let fonts = fonts_in(std::env::split_paths(dirs));
        if !fonts.is_empty() {
            return fonts;
        }
    }
    system_emoji_font().into_iter().collect()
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

/// `NotoColorEmoji.ttf` under the XDG font directories (`$XDG_DATA_HOME/fonts`, `~/.fonts`,
/// `$XDG_DATA_DIRS/fonts`, defaulting to /usr/local/share and /usr/share), a few levels deep:
/// Debian has it in /usr/share/fonts/truetype/noto, Arch in /usr/share/fonts/noto.
fn system_emoji_font() -> Option<Vec<u8>> {
    use std::path::PathBuf;
    let mut roots: Vec<PathBuf> = Vec::new();
    match std::env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        Some(d) => roots.push(PathBuf::from(d).join("fonts")),
        None => roots.extend(dirs::home_dir().map(|h| h.join(".local/share/fonts"))),
    }
    roots.extend(dirs::home_dir().map(|h| h.join(".fonts")));
    let sys = std::env::var_os("XDG_DATA_DIRS")
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    roots.extend(
        std::env::split_paths(&sys)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("fonts")),
    );
    fn find(dir: &std::path::Path, depth: u32) -> Option<PathBuf> {
        let mut subdirs = Vec::new();
        for e in std::fs::read_dir(dir).ok()?.flatten() {
            let path = e.path();
            if e.file_name() == "NotoColorEmoji.ttf" {
                return Some(path);
            }
            if depth > 0 && path.is_dir() {
                subdirs.push(path);
            }
        }
        subdirs.sort();
        subdirs.iter().find_map(|d| find(d, depth - 1))
    }
    let path = roots.iter().find_map(|r| find(r, 3))?;
    std::fs::read(path).ok()
}
