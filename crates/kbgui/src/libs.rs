//! The display libraries the window system opens at run time (winit, xkbcommon and softbuffer
//! `dlopen` them), probed before the event loop starts: a missing one would otherwise panic
//! deep inside winit ("Library libxkbcommon-x11.so could not be loaded."). The nix build finds
//! them through its RUNPATH (the probe runs from the executable, so its RUNPATH applies); the
//! portable build by soname from the system.

/// What X11 needs (winit, xkbcommon-dl, softbuffer).
pub const X11: &[&str] = &[
    "libX11.so.6",
    "libX11-xcb.so.1",
    "libxcb.so.1",
    "libXcursor.so.1",
    "libXi.so.6",
    "libxkbcommon.so.0",
    "libxkbcommon-x11.so.0",
];
/// What Wayland needs.
pub const WAYLAND: &[&str] = &["libwayland-client.so.0", "libxkbcommon.so.0"];

/// The backend winit 0.30 picks (`platform_impl/linux/mod.rs`, `EventLoop::new`): Wayland if
/// `WAYLAND_DISPLAY` or `WAYLAND_SOCKET` is set (non-empty), else X11 if `DISPLAY` is; there
/// is no fallback from one to the other and no environment override (iced forces none).
/// `None`: neither, and winit reports that itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Wayland,
    X11,
}

pub fn backend(var: impl Fn(&str) -> Option<String>) -> Option<Backend> {
    let set = |k: &str| var(k).is_some_and(|v| !v.is_empty());
    if set("WAYLAND_DISPLAY") || set("WAYLAND_SOCKET") {
        Some(Backend::Wayland)
    } else if set("DISPLAY") {
        Some(Backend::X11)
    } else {
        None
    }
}

/// The libraries `backend` needs that cannot be loaded, if any.
pub fn missing(backend: Option<Backend>, loads: impl Fn(&str) -> bool) -> Vec<&'static str> {
    let libs = match backend {
        Some(Backend::Wayland) => WAYLAND,
        Some(Backend::X11) => X11,
        None => &[],
    };
    libs.iter().copied().filter(|l| !loads(l)).collect()
}

/// What to tell the user when `missing` libraries cannot be loaded.
pub fn message(missing: &[&str]) -> String {
    format!(
        "rustkeybase cannot open its window: these system libraries or their dependencies could not be loaded:\n  {}\n\n\
         Install them:\n  \
         Debian/Ubuntu: sudo apt install libx11-xcb1 libxcursor1 libxi6 libxkbcommon-x11-0\n  \
         Fedora/RHEL:   sudo dnf install libX11-xcb libXcursor libXi libxkbcommon-x11\n  \
         (Wayland: libwayland-client0 libxkbcommon0 / libwayland-client libxkbcommon)\n\
         See README-portable.txt. With nix, run the nix build instead (`nix build .`), which \
         brings its own.\n",
        missing.join(", ")
    )
}

/// Whether the dynamic loader can open `soname` (it is closed again).
fn loads(soname: &str) -> bool {
    // SAFETY: loading a system display library runs its initializers, as winit does when it
    // opens the same library moments later.
    unsafe { libloading::Library::new(soname) }.is_ok()
}

/// Exit with a clear message (code 1) if the window system's libraries are missing.
pub fn check_or_exit() {
    let backend = backend(|k| std::env::var(k).ok());
    let missing = missing(backend, loads);
    if !missing.is_empty() {
        eprint!("{}", message(&missing));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_backend_as_winit_does() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        assert_eq!(backend(env(&[("DISPLAY", ":0")])), Some(Backend::X11));
        assert_eq!(backend(env(&[("DISPLAY", ":0"), ("WAYLAND_DISPLAY", "wayland-0")])), Some(Backend::Wayland));
        // A socket-only Wayland session (no X11 at all).
        assert_eq!(backend(env(&[("WAYLAND_SOCKET", "5")])), Some(Backend::Wayland));
        // Empty values count as unset.
        assert_eq!(backend(env(&[("WAYLAND_DISPLAY", ""), ("DISPLAY", ":1")])), Some(Backend::X11));
        assert_eq!(backend(env(&[("WAYLAND_DISPLAY", ""), ("DISPLAY", "")])), None);
    }

    #[test]
    fn reports_what_the_backend_misses() {
        let all = |_: &str| true;
        assert!(missing(Some(Backend::X11), all).is_empty());
        assert!(missing(Some(Backend::Wayland), all).is_empty());
        // The reported qube: no libxkbcommon at all.
        let no_xkb = |l: &str| !l.starts_with("libxkbcommon");
        assert_eq!(missing(Some(Backend::X11), no_xkb), vec!["libxkbcommon.so.0", "libxkbcommon-x11.so.0"]);
        assert_eq!(missing(Some(Backend::Wayland), no_xkb), vec!["libxkbcommon.so.0"]);
        // Wayland needs no X11 library.
        let wl_only = |l: &str| WAYLAND.contains(&l);
        assert!(missing(Some(Backend::Wayland), wl_only).is_empty());
        assert_eq!(missing(Some(Backend::X11), wl_only).len(), X11.len() - 1);
        // No display at all: winit says so itself.
        assert!(missing(None, |_: &str| false).is_empty());
        let m = missing(Some(Backend::Wayland), |_: &str| false);
        let text = message(&m);
        assert!(text.contains("libwayland-client.so.0") && text.contains("nix build ."));
        assert!(message(&missing(Some(Backend::X11), no_xkb)).contains("libxkbcommon-x11-0"));
    }

    #[test]
    fn probes_the_real_loader() {
        assert!(loads("libc.so.6"));
        assert!(!loads("librustkeybase-no-such-library.so.7"));
    }
}
