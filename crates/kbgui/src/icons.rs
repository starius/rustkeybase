//! Original application icons drawn from simple geometry. No service logos or icon fonts.
//! Rasterization uses the existing image widget, including the CPU renderer. Handles are
//! cached so rebuilding a view does not regenerate its icons or upload fresh image data.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use iced::widget::{container, image, text};
use iced::{Color, Element};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    Chat,
    Settings,
    Search,
    Exclamation,
    Lock,
    Info,
    Close,
    Reacji,
    Clock,
    Emoji,
    HandWave,
    Pawprint,
    Apple,
    Airplane,
    Basketball,
    Music,
    Checkbox,
    Flag,
    Reply,
    Clipboard,
    Link,
    Edit,
    Trash,
    Envelope,
    Compose,
    Attachment,
    Download,
    File,
    Folder,
    FolderUp,
    FolderDownloads,
    Timer,
    Boom,
    BombSolid,
    TimerSolid,
    Bot,
    ArrowUp,
    ArrowDown,
    Devices,
    ProofGood,
    ProofBroken,
    ProofPending,
    Refresh,
    IdTwitter,
    IdGithub,
    IdReddit,
    IdHackernews,
    IdFacebook,
    IdMastodon,
    IdWebsite,
    IdPgp,
    IdBitcoin,
    IdZcash,
    IdStellar,
    IdDevices,
    Person,
}

pub fn icon<'a, M: 'a>(i: Icon, size: f32, color: Color) -> Element<'a, M> {
    // Text abbreviations identify linked services without reproducing their logos.
    let label = match i {
        Icon::IdTwitter => Some("X"),
        Icon::IdGithub => Some("GH"),
        Icon::IdReddit => Some("R"),
        Icon::IdHackernews => Some("HN"),
        Icon::IdFacebook => Some("FB"),
        Icon::IdMastodon => Some("M"),
        Icon::IdPgp => Some("PGP"),
        Icon::IdBitcoin => Some("BTC"),
        Icon::IdZcash => Some("ZEC"),
        Icon::IdStellar => Some("XLM"),
        _ => None,
    };
    if let Some(label) = label {
        return container(
            text(label)
                .font(crate::style::SEMIBOLD)
                .size(size * 0.42)
                .color(color),
        )
        .center(size)
        .into();
    }
    type Key = (Icon, u32, [u8; 4]);
    static CACHE: OnceLock<Mutex<HashMap<Key, image::Handle>>> = OnceLock::new();
    let edge = (size * 2.0).ceil().clamp(1.0, 128.0) as u32;
    let rgba = color.into_rgba8();
    let key = (i, edge, rgba);
    let mut cache = CACHE
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let handle = cache
        .entry(key)
        .or_insert_with(|| raster(i, edge, rgba))
        .clone();
    // Bound the cache even when a caller supplies many colors or sizes.
    if cache.len() > 256 {
        cache.clear();
    }
    image(handle).width(size).height(size).into()
}

type Point = (f32, f32);
enum Shape {
    Line(Point, Point),
    Circle(Point, f32, bool),
    Rect(Point, Point),
}

fn line(shapes: &mut Vec<Shape>, points: &[Point]) {
    shapes.extend(points.windows(2).map(|p| Shape::Line(p[0], p[1])));
}

fn shapes(i: Icon) -> Vec<Shape> {
    use Icon::*;
    use Shape::*;
    let mut s = Vec::new();
    match i {
        Chat => {
            line(
                &mut s,
                &[
                    (4., 4.),
                    (20., 4.),
                    (20., 16.),
                    (10., 16.),
                    (5., 20.),
                    (5., 16.),
                    (4., 16.),
                    (4., 4.),
                ],
            );
            line(&mut s, &[(8., 8.), (16., 8.)]);
            line(&mut s, &[(8., 12.), (13., 12.)]);
        }
        Settings => {
            s.push(Circle((12., 12.), 6., false));
            s.push(Circle((12., 12.), 2., false));
            for n in 0..8 {
                let a = n as f32 * std::f32::consts::FRAC_PI_4;
                s.push(Line(
                    (12. + 6. * a.cos(), 12. + 6. * a.sin()),
                    (12. + 9. * a.cos(), 12. + 9. * a.sin()),
                ));
            }
        }
        Search => {
            s.push(Circle((10., 10.), 6., false));
            s.push(Line((15., 15.), (21., 21.)));
        }
        Exclamation => {
            line(&mut s, &[(12., 3.), (22., 20.), (2., 20.), (12., 3.)]);
            s.push(Line((12., 9.), (12., 13.)));
            s.push(Circle((12., 17.), 0.8, true));
        }
        Lock => {
            s.push(Rect((5., 10.), (19., 21.)));
            line(
                &mut s,
                &[
                    (8., 10.),
                    (8., 6.),
                    (10., 3.),
                    (14., 3.),
                    (16., 6.),
                    (16., 10.),
                ],
            );
            s.push(Line((12., 14.), (12., 17.)));
        }
        Info => {
            s.push(Circle((12., 12.), 9., false));
            s.push(Circle((12., 7.), 1., true));
            s.push(Line((12., 11.), (12., 17.)));
        }
        Close | ProofBroken => {
            if matches!(i, ProofBroken) {
                s.push(Circle((12., 12.), 9., false));
            }
            s.push(Line((8., 8.), (16., 16.)));
            s.push(Line((16., 8.), (8., 16.)));
        }
        Reacji | Emoji => {
            s.push(Circle((12., 12.), 9., false));
            s.push(Circle((8., 9.), 0.9, true));
            s.push(Circle((16., 9.), 0.9, true));
            line(&mut s, &[(7., 14.), (9., 17.), (15., 17.), (17., 14.)]);
        }
        Clock => {
            s.push(Circle((12., 12.), 9., false));
            line(&mut s, &[(12., 6.), (12., 12.), (17., 15.)]);
        }
        HandWave => {
            line(&mut s, &[(7., 20.), (4., 13.), (6., 12.), (9., 15.), (7., 5.),
                (9., 4.), (11., 11.), (11., 3.), (13., 3.), (14., 11.),
                (15., 4.), (17., 5.), (16., 13.), (19., 8.), (21., 9.), (19., 18.), (15., 21.), (7., 20.)]);
        }
        Pawprint => {
            s.push(Circle((12., 16.), 4., false));
            for p in [(5., 10.), (9., 5.), (15., 5.), (19., 10.)] {
                s.push(Circle(p, 1.7, true));
            }
        }
        Apple => {
            line(&mut s, &[(12., 8.), (8., 7.), (4., 10.), (4., 16.), (8., 21.),
                (12., 20.), (16., 21.), (20., 16.), (20., 10.), (16., 7.), (12., 8.)]);
            line(&mut s, &[(12., 8.), (12., 4.), (16., 3.)]);
        }
        Airplane => {
            line(&mut s, &[(12., 3.), (14., 11.), (21., 15.), (21., 17.), (14., 15.),
                (14., 19.), (17., 21.), (7., 21.), (10., 19.), (10., 15.), (3., 17.),
                (3., 15.), (10., 11.), (12., 3.)]);
        }
        Basketball => {
            s.push(Circle((12., 12.), 9., false));
            s.push(Line((3., 12.), (21., 12.)));
            s.push(Line((12., 3.), (12., 21.)));
            line(&mut s, &[(5., 6.), (9., 9.), (9., 15.), (5., 18.)]);
            line(&mut s, &[(19., 6.), (15., 9.), (15., 15.), (19., 18.)]);
        }
        Music => {
            s.push(Circle((6., 18.), 2.5, true));
            s.push(Circle((17., 15.), 2.5, true));
            line(&mut s, &[(8., 18.), (8., 6.), (19., 3.), (19., 15.)]);
            s.push(Line((8., 10.), (19., 7.)));
        }
        Checkbox => {
            s.push(Rect((3., 3.), (21., 21.)));
            line(&mut s, &[(7., 12.), (10., 15.), (17., 8.)]);
        }
        Flag => {
            s.push(Line((5., 3.), (5., 21.)));
            line(&mut s, &[(5., 4.), (20., 4.), (17., 9.), (20., 14.), (5., 14.)]);
        }
        Reply => {
            line(&mut s, &[(9., 5.), (3., 11.), (9., 17.)]);
            line(&mut s, &[(3., 11.), (14., 11.), (19., 14.), (21., 19.)]);
        }
        Clipboard => {
            s.push(Rect((6., 5.), (19., 21.)));
            s.push(Rect((9., 3.), (16., 7.)));
            s.push(Line((9., 12.), (16., 12.)));
            s.push(Line((9., 16.), (14., 16.)));
        }
        Attachment => {
            // An open paperclip, with nested bends rather than the copy-link chain.
            line(
                &mut s,
                &[
                    (18., 8.), (18., 16.), (17., 19.), (15., 21.), (10., 21.),
                    (7., 19.), (6., 16.), (6., 6.), (7., 4.), (9., 3.),
                    (13., 3.), (15., 5.), (15., 15.), (14., 17.), (12., 18.),
                    (10., 17.), (9., 15.), (9., 7.), (10., 6.), (11., 6.),
                    (12., 7.), (12., 14.),
                ],
            );
        }
        Link => {
            line(
                &mut s,
                &[
                    (9., 15.),
                    (6., 18.),
                    (3., 15.),
                    (3., 12.),
                    (9., 6.),
                    (12., 6.),
                    (15., 9.),
                ],
            );
            line(
                &mut s,
                &[
                    (15., 9.),
                    (18., 6.),
                    (21., 9.),
                    (21., 12.),
                    (15., 18.),
                    (12., 18.),
                    (9., 15.),
                ],
            );
            s.push(Line((8., 16.), (16., 8.)));
        }
        Edit | Compose => {
            if matches!(i, Compose) {
                line(
                    &mut s,
                    &[(12., 4.), (4., 4.), (4., 20.), (20., 20.), (20., 12.)],
                );
            }
            line(
                &mut s,
                &[
                    (7., 17.),
                    (8., 13.),
                    (17., 4.),
                    (20., 7.),
                    (11., 16.),
                    (7., 17.),
                ],
            );
            s.push(Line((15., 6.), (18., 9.)));
        }
        Trash => {
            line(&mut s, &[(6., 7.), (7., 21.), (17., 21.), (18., 7.)]);
            s.push(Line((4., 6.), (20., 6.)));
            s.push(Rect((9., 3.), (15., 6.)));
            s.push(Line((10., 10.), (10., 17.)));
            s.push(Line((14., 10.), (14., 17.)));
        }
        Envelope => {
            s.push(Rect((3., 5.), (21., 19.)));
            line(&mut s, &[(3., 6.), (12., 13.), (21., 6.)]);
        }
        Download | ArrowDown | ArrowUp => {
            let (top, tip) = if matches!(i, ArrowUp) {
                (20., 4.)
            } else {
                (4., 18.)
            };
            s.push(Line((12., top), (12., tip)));
            let wing = if matches!(i, ArrowUp) {
                tip + 6.
            } else {
                tip - 6.
            };
            line(&mut s, &[(6., wing), (12., tip), (18., wing)]);
            if matches!(i, Download) {
                line(&mut s, &[(4., 18.), (4., 21.), (20., 21.), (20., 18.)]);
            }
        }
        File => {
            line(
                &mut s,
                &[
                    (5., 3.),
                    (14., 3.),
                    (20., 9.),
                    (20., 21.),
                    (5., 21.),
                    (5., 3.),
                ],
            );
            line(&mut s, &[(14., 3.), (14., 9.), (20., 9.)]);
        }
        Folder | FolderUp | FolderDownloads => {
            line(
                &mut s,
                &[
                    (3., 7.),
                    (3., 4.),
                    (10., 4.),
                    (13., 7.),
                    (21., 7.),
                    (21., 20.),
                    (3., 20.),
                    (3., 7.),
                ],
            );
            if !matches!(i, Folder) {
                let (top, tip, wing) = if matches!(i, FolderUp) {
                    (17., 10., 13.)
                } else {
                    (10., 17., 14.)
                };
                s.push(Line((12., top), (12., tip)));
                line(&mut s, &[(9., wing), (12., tip), (15., wing)]);
            }
        }
        Timer | TimerSolid => {
            s.push(Circle((12., 14.), 7., false));
            s.push(Line((9., 3.), (15., 3.)));
            s.push(Line((12., 3.), (12., 7.)));
            s.push(Line((17., 7.), (19., 5.)));
            line(&mut s, &[(12., 10.), (12., 14.), (15., 14.)]);
        }
        Boom => {
            line(
                &mut s,
                &[
                    (12., 3.),
                    (14., 8.),
                    (21., 5.),
                    (17., 11.),
                    (22., 15.),
                    (15., 15.),
                    (15., 22.),
                    (11., 17.),
                    (5., 21.),
                    (7., 14.),
                    (2., 11.),
                    (9., 10.),
                    (12., 3.),
                ],
            );
        }
        BombSolid => {
            s.push(Circle((10., 15.), 6., false));
            line(&mut s, &[(14., 10.), (17., 7.), (17., 4.), (20., 3.)]);
            s.push(Line((20., 5.), (22., 7.)));
            s.push(Line((21., 2.), (22., 2.)));
        }
        Bot => {
            s.push(Rect((4., 7.), (20., 20.)));
            s.push(Line((12., 3.), (12., 7.)));
            s.push(Circle((12., 3.), 1., true));
            s.push(Circle((8., 12.), 1., true));
            s.push(Circle((16., 12.), 1., true));
            s.push(Line((8., 17.), (16., 17.)));
        }
        Devices | IdDevices => {
            s.push(Rect((2., 4.), (17., 16.)));
            s.push(Rect((15., 10.), (22., 21.)));
            s.push(Line((7., 16.), (7., 20.)));
            s.push(Line((4., 20.), (11., 20.)));
        }
        ProofGood => {
            s.push(Circle((12., 12.), 9., false));
            line(&mut s, &[(7., 12.), (10., 15.), (17., 8.)]);
        }
        ProofPending => {
            s.push(Circle((12., 12.), 9., false));
            for x in [7., 12., 17.] {
                s.push(Circle((x, 12.), 0.9, true));
            }
        }
        Refresh => {
            line(
                &mut s,
                &[
                    (20., 10.),
                    (18., 5.),
                    (12., 3.),
                    (6., 5.),
                    (3., 11.),
                    (5., 18.),
                    (12., 21.),
                    (18., 19.),
                ],
            );
            line(&mut s, &[(15., 10.), (20., 10.), (21., 5.)]);
        }
        IdWebsite => {
            s.push(Circle((12., 12.), 9., false));
            s.push(Rect((8., 4.), (16., 20.)));
            s.push(Line((4., 9.), (20., 9.)));
            s.push(Line((4., 15.), (20., 15.)));
        }
        Person => {
            s.push(Circle((12., 7.), 4., false));
            line(
                &mut s,
                &[
                    (4., 21.),
                    (5., 16.),
                    (8., 13.),
                    (16., 13.),
                    (19., 16.),
                    (20., 21.),
                ],
            );
        }
        // These variants are rendered as text before rasterization.
        IdTwitter | IdGithub | IdReddit | IdHackernews | IdFacebook | IdMastodon | IdPgp
        | IdBitcoin | IdZcash | IdStellar => unreachable!(),
    }
    s
}

fn distance(p: Point, shape: &Shape) -> f32 {
    let len = |x: f32, y: f32| x.hypot(y);
    match *shape {
        Shape::Line(a, b) => {
            let (dx, dy) = (b.0 - a.0, b.1 - a.1);
            let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / (dx * dx + dy * dy).max(f32::EPSILON))
                .clamp(0., 1.);
            len(p.0 - a.0 - t * dx, p.1 - a.1 - t * dy) - 0.85
        }
        Shape::Circle(c, r, fill) => {
            let d = len(p.0 - c.0, p.1 - c.1) - r;
            if fill { d } else { d.abs() - 0.85 }
        }
        Shape::Rect(a, b) => {
            let x = (p.0 - (a.0 + b.0) * 0.5).abs() - (b.0 - a.0) * 0.5;
            let y = (p.1 - (a.1 + b.1) * 0.5).abs() - (b.1 - a.1) * 0.5;
            (len(x.max(0.), y.max(0.)) + x.max(y).min(0.)).abs() - 0.85
        }
    }
}

fn raster(i: Icon, edge: u32, color: [u8; 4]) -> image::Handle {
    image::Handle::from_rgba(edge, edge, raster_pixels(i, edge, color))
}

fn raster_pixels(i: Icon, edge: u32, color: [u8; 4]) -> Vec<u8> {
    let s = shapes(i);
    let scale = edge as f32 / 24.;
    let mut pixels = Vec::with_capacity(edge as usize * edge as usize * 4);
    for y in 0..edge {
        for x in 0..edge {
            let p = ((x as f32 + 0.5) / scale, (y as f32 + 0.5) / scale);
            let d = s
                .iter()
                .map(|shape| distance(p, shape))
                .fold(f32::INFINITY, f32::min);
            let alpha = (0.5 - d * scale).clamp(0., 1.);
            pixels.extend_from_slice(&[
                color[0],
                color[1],
                color[2],
                (color[3] as f32 * alpha).round() as u8,
            ]);
        }
    }
    pixels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icons_remain_visible_unclipped_and_transparent_at_ui_sizes() {
        use Icon::*;
        let icons = [
            Chat,
            Settings,
            Search,
            Exclamation,
            Lock,
            Info,
            Close,
            Reacji,
            Clock,
            Emoji,
            HandWave,
            Pawprint,
            Apple,
            Airplane,
            Basketball,
            Music,
            Checkbox,
            Flag,
            Reply,
            Clipboard,
            Link,
            Edit,
            Trash,
            Envelope,
            Compose,
            Attachment,
            Download,
            File,
            Folder,
            FolderUp,
            FolderDownloads,
            Timer,
            Boom,
            BombSolid,
            TimerSolid,
            Bot,
            ArrowUp,
            ArrowDown,
            Devices,
            ProofGood,
            ProofBroken,
            ProofPending,
            Refresh,
            IdWebsite,
            IdDevices,
            Person,
        ];
        for i in icons {
            for edge in [24, 48, 96] {
                let rgba = raster_pixels(i, edge, [20, 80, 160, 127]);
                assert_eq!(rgba.len(), edge as usize * edge as usize * 4);
                let pixels = rgba.as_chunks::<4>().0;
                assert!(pixels.iter().any(|p| p[3] > 100));
                assert!(
                    pixels.iter()
                        .all(|p| p[..3] == [20, 80, 160] && p[3] <= 127)
                );
                for y in 0..edge {
                    for x in 0..edge {
                        if x == 0 || y == 0 || x == edge - 1 || y == edge - 1 {
                            assert_eq!(rgba[((y * edge + x) * 4 + 3) as usize], 0, "clipped icon");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn security_proof_states_have_distinct_visible_marks() {
        let color = [0, 0, 0, 255];
        let good = raster_pixels(Icon::ProofGood, 48, color);
        let broken = raster_pixels(Icon::ProofBroken, 48, color);
        let pending = raster_pixels(Icon::ProofPending, 48, color);
        assert_ne!(good, broken);
        assert_ne!(good, pending);
        assert_ne!(broken, pending);
    }
}
