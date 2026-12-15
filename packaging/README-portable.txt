rustkeybase portable build (x86_64 Linux, glibc)
================================================

rustkeybase  the desktop app (Keybase chat client)
kbcli        the command-line test client

All Rust code (and the unwinder) is linked into the binaries. They link only to
glibc (libc, libm, libdl, libpthread) and use the standard loader
(/lib64/ld-linux-x86-64.so.2); there is no RUNPATH.

Runtime requirements
--------------------
- glibc 2.28 or newer (Debian 10+, Ubuntu 18.10+, RHEL/Alma/Rocky 8+, Fedora 29+).
- Loaded at run time, by soname, from the system library path:
  - X11: libX11.so.6, libX11-xcb.so.1, libxcb.so.1, libXcursor.so.1, libXi.so.6,
    libxkbcommon.so.0 and libxkbcommon-x11.so.0 (which needs libxcb-xkb.so.1)
    (Debian/Ubuntu: libx11-xcb1 libxcursor1 libxi6 libxkbcommon-x11-0;
     Fedora/RHEL: libX11-xcb libXcursor libXi libxkbcommon-x11)
  - or Wayland: libwayland-client.so.0 and libxkbcommon.so.0
- Optional: a D-Bus session bus (notifications, "Show in folder", the desktop file
  dialog through xdg-desktop-portal). The portal file dialog also needs
  libdbus-1.so.3 (Debian/Ubuntu: libdbus-1-3; Fedora/RHEL: dbus-libs); without it the
  app uses its built-in file browser.
- Optional: color emoji. Text fonts are built in. The app loads NotoColorEmoji.ttf
  from the usual font directories (~/.local/share/fonts, /usr/share/fonts, ...;
  Debian/Ubuntu: fonts-noto-color-emoji). RUSTKEYBASE_EXTRA_FONTS=<dir>[:<dir>...]
  loads every .ttf/.otf in those directories instead.

Run ./rustkeybase. Data lives in $XDG_DATA_HOME/rustkeybase (~/.local/share/rustkeybase).
