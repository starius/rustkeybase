//! Chat palette (from shared/styles/colors.tsx), fonts, icons, and
//! widget style helpers.

use iced::widget::{button, container, text_editor, text_input};
use iced::{Background, Border, Color, Font, color, font};

pub use crate::icons::{Icon, icon};

pub const FONTS: [&[u8]; 6] = [
    include_bytes!("../assets/fonts/Figtree-Medium.ttf"),
    include_bytes!("../assets/fonts/Figtree-MediumItalic.ttf"),
    include_bytes!("../assets/fonts/Figtree-SemiBold.ttf"),
    include_bytes!("../assets/fonts/Figtree-Bold.ttf"),
    // Figtree upstream 032dfa7fe219ef3a02890d6d3add84eacc9aebfe/fonts/ttf;
    // SHA-256 a79c6930ff01245bc1c809acfe80e8defe55cbd21086f12b148e382548f220e2.
    // Covered by the bundled Figtree-OFL.txt, like the other Figtree faces.
    include_bytes!("../assets/fonts/Figtree-BoldItalic.ttf"),
    include_bytes!("../assets/fonts/SourceCodePro-Regular.otf"),
];

const fn kb(weight: font::Weight) -> Font {
    Font { family: font::Family::Name("Figtree"), weight, stretch: font::Stretch::Normal, style: font::Style::Normal }
}
pub const REGULAR: Font = kb(font::Weight::Medium);
pub const SEMIBOLD: Font = kb(font::Weight::Semibold);
pub const BOLD: Font = kb(font::Weight::Bold);
pub const ITALIC: Font = Font { style: font::Style::Italic, ..REGULAR };
pub const BOLD_ITALIC: Font = Font { style: font::Style::Italic, ..BOLD };
/// Code, as the official client's fontTerminal.
pub const MONO: Font = Font::with_name("Source Code Pro");
/// Noto Color Emoji v2.051 (Unicode 17.0; SIL OFL, `NotoColorEmoji-OFL.txt`), built in so emoji
/// look the same everywhere: `fonts/NotoColorEmoji.ttf` of
/// <https://github.com/googlefonts/noto-emoji/tree/v2.051>, sha256
/// 72a635cb3d2f3524c51620cdde406b217204e8a6a06c6a096ff8ed4b5fd6e27b. Its glyphs are PNG bitmaps
/// (CBDT), which cosmic-text scales to the text size. Loaded by `extra_fonts` in main.rs unless
/// `RUSTKEYBASE_EXTRA_FONTS` replaces it.
pub const EMOJI_FONT: &[u8] = include_bytes!("../assets/fonts/NotoColorEmoji.ttf");
/// Color emoji: only emoji spans use it (normal text keeps Figtree); cosmic-text also falls back
/// to it, as the last resort, for characters no other font has.
pub const EMOJI: Font = Font::with_name("Noto Color Emoji");
/// Colors resolved for the current mode (names as in colors.tsx).
#[derive(Debug, Clone, Copy)]
pub struct Pal {
    pub white: Color,
    pub black: Color,
    pub black_50: Color,
    pub black_35: Color,
    pub black_20: Color,
    pub black_10: Color,
    pub black_05: Color,
    pub blue: Color,
    pub blue_dark: Color,
    pub blue_lighter: Color,
    pub blue_grey: Color,
    pub blue_grey_dark: Color,
    pub red: Color,
    pub red_dark: Color,
    pub orange: Color,
    pub yellow: Color,
    pub blue_lighter2: Color,
    pub yellow_alt: Color,
    /// Search matches and the selected message, keeping the normal text colors.
    pub search_match: Color,
    pub search_selected: Color,
    pub brown_75: Color,
    pub green_dark: Color,
    /// Followed chat usernames, readable on the conversation's light/dark surfaces.
    pub followed_username: Color,
    pub tab_bg: Color,
    pub tab_selected: Color,
    pub tab_label: Color,
}

const fn a(c: Color, alpha: f32) -> Color {
    Color { a: alpha, ..c }
}

impl Pal {
    pub fn new(dark: bool) -> Self {
        let (white, ink) = if dark { (color!(0x191919), Color::WHITE) } else { (Color::WHITE, Color::BLACK) };
        Self {
            white,
            black: a(ink, 0.85),
            black_50: a(ink, 0.5),
            black_35: a(ink, 0.35),
            black_20: a(ink, 0.2),
            black_10: a(ink, 0.1),
            black_05: a(ink, 0.05),
            blue: color!(0x4C8EFF),
            blue_dark: color!(0x3663EA),
            blue_lighter: if dark { color!(0x4C8EFF) } else { color!(0xA8CCFF) },
            blue_grey: if dark { color!(0x202020) } else { color!(0xF2F4F7) },
            blue_grey_dark: if dark { Color::from_rgba8(24, 45, 110, 0.5) } else { color!(0xE0E8F6) },
            red: color!(0xFF4D61),
            red_dark: color!(0xEB253B),
            orange: color!(0xFF6F21),
            yellow: color!(0xFFF75A),
            blue_lighter2: if dark { Color::from_rgba8(24, 45, 110, 0.5) } else { color!(0xEBF2FC) },
            yellow_alt: if dark { color!(0xC3C390) } else { color!(0xFFFFC0) },
            search_match: if dark { color!(0x66520F) } else { color!(0xFFF75A) },
            search_selected: if dark { color!(0x343027) } else { color!(0xFFFFC0) },
            brown_75: Color::from_rgba8(71, 31, 17, 0.75),
            green_dark: color!(0x189E7A),
            followed_username: if dark { color!(0x64E4B4) } else { color!(0x087B58) },
            // tab-bar.css
            tab_bg: if dark { color!(0x2D2D2D) } else { color!(0x3663EA) },
            tab_selected: if dark { color!(0x1f1f1f) } else { Color::from_rgba8(76, 142, 255, 0.4) },
            tab_label: if dark { a(Color::WHITE, 0.5) } else { color!(0xA8CCFF) },
        }
    }

    /// Stable per-user avatar color.
    pub fn avatar(&self, name: &str) -> Color {
        const C: [Color; 8] = [
            color!(0x4C8EFF),
            color!(0x37BD99),
            color!(0x8852FF),
            color!(0xFF6F21),
            color!(0xFF4D61),
            color!(0x6D3FD1),
            color!(0x189E7A),
            color!(0xFFB800),
        ];
        let h = name.bytes().fold(5381u32, |h, b| h.wrapping_mul(33) ^ b as u32);
        C[h as usize % C.len()]
    }
}

pub fn bg(c: Color) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| container::Style { background: Some(c.into()), ..Default::default() }
}

pub fn rounded(c: Color, radius: f32, border: Option<Color>) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| container::Style {
        background: Some(c.into()),
        border: Border { radius: radius.into(), width: border.map_or(0.0, |_| 1.0), color: border.unwrap_or_default() },
        ..Default::default()
    }
}

/// Primary (blue) / danger / secondary buttons as in common-adapters/button.
#[derive(Clone, Copy)]
pub enum Btn {
    Primary,
    Secondary,
    Danger,
}

pub fn btn(p: Pal, kind: Btn) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bgc, fg) = match kind {
            Btn::Primary => (p.blue, Color::WHITE),
            Btn::Secondary => (p.black_05, p.blue_dark),
            Btn::Danger => (p.red, Color::WHITE),
        };
        let bgc = match status {
            button::Status::Hovered | button::Status::Pressed => Color { a: (bgc.a * 0.8).max(0.1), ..bgc },
            button::Status::Disabled => Color { a: bgc.a * 0.5, ..bgc },
            button::Status::Active => bgc,
        };
        button::Style {
            background: Some(bgc.into()),
            text_color: fg,
            border: Border { radius: 100.0.into(), ..Default::default() },
            ..Default::default()
        }
    }
}

/// A transparent clickable area with an optional hover background.
pub fn plain(hover: Option<Color>) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_, status| button::Style {
        background: match status {
            button::Status::Hovered | button::Status::Pressed => hover.map(Background::Color),
            _ => None,
        },
        ..Default::default()
    }
}

/// A clickable list row: tinted with `selected` when it is the current choice, `hover` else.
pub fn choice(selected: Option<Color>, hover: Color) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_, status| button::Style {
        background: selected
            .or(matches!(status, button::Status::Hovered | button::Status::Pressed).then_some(hover))
            .map(Background::Color),
        ..Default::default()
    }
}

pub fn input(p: Pal) -> impl Fn(&iced::Theme, text_input::Status) -> text_input::Style {
    move |_, status| text_input::Style {
        background: p.white.into(),
        border: Border {
            radius: 4.0.into(),
            width: 1.0,
            color: if matches!(status, text_input::Status::Focused { .. }) { p.blue } else { p.black_20 },
        },
        icon: p.black_50,
        placeholder: p.black_35,
        value: p.black,
        selection: p.blue_lighter,
    }
}

/// Inbox filter box: borderless, rounded, black_10 fill.
pub fn filter_input(p: Pal) -> impl Fn(&iced::Theme, text_input::Status) -> text_input::Style {
    move |_, _| text_input::Style {
        background: p.black_10.into(),
        border: Border { radius: 4.0.into(), ..Default::default() },
        icon: p.black_50,
        placeholder: p.black_50,
        value: p.black,
        selection: p.blue_lighter,
    }
}

pub fn editor(p: Pal) -> impl Fn(&iced::Theme, text_editor::Status) -> text_editor::Style {
    move |_, _| text_editor::Style {
        background: Color::TRANSPARENT.into(),
        border: Border::default(),
        placeholder: p.black_35,
        value: p.black,
        selection: p.blue_lighter,
    }
}
