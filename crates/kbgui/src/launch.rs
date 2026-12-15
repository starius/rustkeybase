//! Handing things to the desktop: web links and "Show in folder". Downloaded files are never
//! opened (they are untrusted).
//!
//! Helpers run with the environment we were started with, minus the library directories
//! listed in `RUSTKEYBASE_WRAPPER_LD_LIBRARY_PATH`: `nix develop` prefixes `LD_LIBRARY_PATH`
//! with nix's runtime libraries for `cargo run` and records them there (the nix package uses
//! a RUNPATH instead). Host programs such as `xdg-open` and the file manager it starts must
//! not load those, or they fail on a glibc mismatch.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Set by `nix develop`: the library directories it prepended to `LD_LIBRARY_PATH`.
const WRAPPER_LIBS: &str = "RUSTKEYBASE_WRAPPER_LD_LIBRARY_PATH";
/// A launcher still running after this is assumed to have handed off successfully.
const HANDOFF: Duration = Duration::from_secs(3);

/// `LD_LIBRARY_PATH` for child processes: ours without the wrapper's entries (`None`: unset it).
fn child_ld_path(current: Option<&OsStr>, wrapper: Option<&OsStr>) -> Option<OsString> {
    let current = current?;
    let Some(wrapper) = wrapper else {
        return Some(current.to_owned());
    };
    let ours: Vec<_> = std::env::split_paths(wrapper).collect();
    let mut kept = std::env::split_paths(current)
        .filter(|p| !p.as_os_str().is_empty() && !ours.contains(p))
        .peekable();
    kept.peek()?;
    std::env::join_paths(kept).ok()
}

/// A host command with the environment we were started with.
fn host_command(program: impl AsRef<OsStr>) -> Command {
    let mut c = Command::new(program);
    let wrapper = std::env::var_os(WRAPPER_LIBS);
    match child_ld_path(std::env::var_os("LD_LIBRARY_PATH").as_deref(), wrapper.as_deref()) {
        Some(p) => c.env("LD_LIBRARY_PATH", p),
        None => c.env_remove("LD_LIBRARY_PATH"),
    };
    c.env_remove(WRAPPER_LIBS).env_remove("RUSTKEYBASE_EXTRA_FONTS");
    // Not even stderr: helpers print the paths they were given.
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    c
}

#[cfg(not(any(target_os = "macos", windows)))]
const OPENER: &str = "xdg-open";
#[cfg(target_os = "macos")]
const OPENER: &str = "open";
#[cfg(windows)]
const OPENER: &str = "explorer";

/// Run the desktop opener on `target`.
async fn run_opener(target: &OsStr) -> Result<(), String> {
    let mut c = host_command(OPENER);
    c.arg(target);
    run(c, OPENER).await
}

/// Run `c`. Fails if it cannot start or exits with an error within [`HANDOFF`]; one that is
/// still running then is left alone (and reaped in the background). `name` is a fixed label;
/// errors carry only it, io error kinds and exit codes (they are logged).
async fn run(mut c: Command, name: &'static str) -> Result<(), String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut child = match c.spawn() {
            Ok(ch) => ch,
            Err(e) => {
                let _ = tx.send(Err(format!("couldn't start {name} ({:?})", e.kind())));
                return;
            }
        };
        let start = std::time::Instant::now();
        let mut tx = Some(tx);
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    // Windows' explorer reports failure even when it worked.
                    let r = if st.success() || cfg!(windows) {
                        Ok(())
                    } else {
                        Err(match st.code() {
                            Some(c) => format!("{name} failed (exit code {c})"),
                            None => format!("{name} was stopped by a signal"),
                        })
                    };
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(r);
                    } else if let Err(e) = r {
                        kbcore::log_warn!("{e} (after handing off)");
                    }
                    return;
                }
                Ok(None) => {}
                Err(e) => {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(Err(format!("{name}: waiting failed ({:?})", e.kind())));
                    }
                    return;
                }
            }
            if start.elapsed() >= HANDOFF
                && let Some(tx) = tx.take()
            {
                let _ = tx.send(Ok(()));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    rx.await.unwrap_or_else(|_| Err("the launcher watcher ended".into()))
}

/// Open a web link in the browser (the caller checks it is http(s)).
pub async fn open_url(url: String) -> Result<(), String> {
    run_opener(OsStr::new(&url)).await.inspect_err(|e| {
        kbcore::log_warn!("opening a link failed: {e}");
    })
}

/// Show `file` in the file manager: selected in its folder through the
/// `org.freedesktop.FileManager1` D-Bus service when there is one, else the folder opened with
/// the desktop opener.
pub async fn show_in_folder(file: std::path::PathBuf) -> Result<(), String> {
    #[cfg(all(unix, not(target_os = "macos")))]
    match tokio::time::timeout(Duration::from_secs(5), show_items(&file)).await {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(e)) => kbcore::log_info!("FileManager1.ShowItems: {e}"),
        Err(_) => kbcore::log_warn!("FileManager1.ShowItems timed out"),
    }
    let dir = file.parent().unwrap_or(Path::new("."));
    // xdg-open guesses the type of what it opens and, failing that (as on some minimal
    // desktops), hands folders to a web browser: start the folder handler ourselves.
    #[cfg(all(unix, not(target_os = "macos")))]
    match folder_handler(dir.to_path_buf()).await {
        Some(argv) => {
            let mut c = host_command(&argv[0]);
            c.args(&argv[1..]);
            match run(c, "the folder application").await {
                Ok(()) => return Ok(()),
                Err(e) => kbcore::log_warn!("default folder handler failed: {e}"),
            }
        }
        None => kbcore::log_info!("no default folder handler found"),
    }
    run_opener(dir.as_os_str()).await.inspect_err(|e| {
        kbcore::log_warn!("showing a download in its folder failed: {e}");
    })
}

/// Errors are fixed texts (D-Bus error messages can echo what was sent, such as the path).
#[cfg(all(unix, not(target_os = "macos")))]
async fn show_items(file: &Path) -> Result<(), &'static str> {
    let conn = zbus::Connection::session()
        .await
        .map_err(|_| "no session bus")?;
    // Only a running or activatable file manager: never wait for a bus timeout.
    let dbus = zbus::fdo::DBusProxy::new(&conn)
        .await
        .map_err(|_| "the bus daemon did not answer")?;
    let name = zbus::names::BusName::try_from("org.freedesktop.FileManager1")
        .map_err(|_| "bad bus name")?;
    let running = dbus.name_has_owner(name.clone()).await.unwrap_or(false);
    let activatable = || async {
        dbus.list_activatable_names()
            .await
            .map(|v| v.iter().any(|n| n.as_str() == name.as_str()))
            .unwrap_or(false)
    };
    if !running && !activatable().await {
        return Err("no file manager service");
    }
    conn.call_method(
        Some(name),
        "/org/freedesktop/FileManager1",
        Some("org.freedesktop.FileManager1"),
        "ShowItems",
        &(vec![file_uri(file)], ""),
    )
    .await
    .map_err(|_| "the file manager refused ShowItems")?;
    Ok(())
}

/// The command line of the default application for folders (`inode/directory`) to open `dir`
/// (looked up on the blocking pool; `xdg-mime` gets [`HANDOFF`] and is killed after that).
#[cfg(all(unix, not(target_os = "macos")))]
async fn folder_handler(dir: std::path::PathBuf) -> Option<Vec<OsString>> {
    tokio::task::spawn_blocking(move || folder_handler_blocking(&dir))
        .await
        .ok()
        .flatten()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn folder_handler_blocking(dir: &Path) -> Option<Vec<OsString>> {
    use std::io::Read;
    let mut child = host_command("xdg-mime")
        .args(["query", "default", "inode/directory"])
        .stdout(Stdio::piped())
        .spawn()
        .inspect_err(|e| kbcore::log_info!("couldn't start xdg-mime ({:?})", e.kind()))
        .ok()?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < HANDOFF => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                kbcore::log_warn!("xdg-mime did not answer in time");
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = Vec::new();
    child.stdout.take()?.take(4096).read_to_end(&mut out).ok()?;
    let id = String::from_utf8(out).ok()?;
    let id = id.lines().next()?.trim();
    if !id.ends_with(".desktop") || id.contains('/') || id.starts_with('.') {
        return None;
    }
    let entry = desktop_dirs()
        .into_iter()
        .find_map(|d| std::fs::read_to_string(d.join("applications").join(id)).ok())?;
    exec_argv(&desktop_exec(&entry)?, dir.as_os_str())
}

/// `$XDG_DATA_HOME` and `$XDG_DATA_DIRS`, with their defaults.
#[cfg(all(unix, not(target_os = "macos")))]
fn desktop_dirs() -> Vec<std::path::PathBuf> {
    let mut v = Vec::new();
    match std::env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        Some(d) => v.push(d.into()),
        None => v.extend(dirs::home_dir().map(|h| h.join(".local/share"))),
    }
    let sys = std::env::var_os("XDG_DATA_DIRS")
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    v.extend(std::env::split_paths(&sys).filter(|p| p.is_absolute()));
    v
}

/// The `Exec` key of a desktop entry's `[Desktop Entry]` group (none for terminal programs).
fn desktop_exec(entry: &str) -> Option<String> {
    let mut in_main = false;
    let mut exec = None;
    for line in entry.lines().map(str::trim) {
        if line.starts_with('[') {
            in_main = line == "[Desktop Entry]";
        } else if in_main && let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "Exec" => exec = Some(v.trim().to_string()),
                "Terminal" if v.trim() == "true" => return None,
                _ => {}
            }
        }
    }
    exec
}

/// Expand a desktop entry `Exec` value for one target: quoting per the spec, `%f %F %u %U`
/// become the target (appended if absent), other field codes are dropped.
fn exec_argv(exec: &str, target: &OsStr) -> Option<Vec<OsString>> {
    let mut words: Vec<String> = Vec::new();
    let (mut cur, mut quoted, mut started) = (String::new(), false, false);
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '\\' if quoted => cur.push(chars.next()?),
            c if c.is_whitespace() && !quoted => {
                if started || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                started = false;
            }
            c => cur.push(c),
        }
    }
    if quoted {
        return None;
    }
    if started || !cur.is_empty() {
        words.push(cur);
    }
    let mut argv = Vec::new();
    let mut placed = false;
    for w in words {
        match w.as_str() {
            "%f" | "%F" | "%u" | "%U" => {
                argv.push(target.to_owned());
                placed = true;
            }
            "%i" | "%c" | "%k" => {}
            _ => {
                // Field codes inside a word: only %% is kept (as %).
                let mut out = String::new();
                let mut it = w.chars();
                while let Some(c) = it.next() {
                    if c == '%' {
                        if it.next()? == '%' {
                            out.push('%');
                        }
                    } else {
                        out.push(c);
                    }
                }
                argv.push(out.into());
            }
        }
    }
    if argv.is_empty() {
        return None;
    }
    if !placed {
        argv.push(target.to_owned());
    }
    Some(argv)
}

/// `file://` URI of an absolute path (percent-encoding all but unreserved bytes and `/`).
#[cfg(unix)]
fn file_uri(p: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut s = String::from("file://");
    for &b in p.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapper_libraries_are_removed_for_children() {
        let o = |s: &str| OsString::from(s);
        assert_eq!(child_ld_path(None, Some(&o("/nix/a"))), None);
        assert_eq!(child_ld_path(Some(&o("/nix/a:/nix/b")), Some(&o("/nix/a:/nix/b"))), None);
        assert_eq!(
            child_ld_path(Some(&o("/nix/a:/nix/b:/opt/lib")), Some(&o("/nix/a:/nix/b"))),
            Some(o("/opt/lib"))
        );
        assert_eq!(child_ld_path(Some(&o("/opt/lib")), None), Some(o("/opt/lib")));
    }

    #[test]
    fn desktop_entries() {
        let e = "[Desktop Entry]\nName=Thunar\nExec=thunar %U\n[Desktop Action x]\nExec=thunar trash:///\n";
        assert_eq!(desktop_exec(e).as_deref(), Some("thunar %U"));
        assert_eq!(desktop_exec("[Desktop Entry]\nExec=mc\nTerminal=true\n"), None);
        let t = OsStr::new("/home/u/Downloads");
        let v = |s: &[&str]| s.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(exec_argv("thunar %U", t), Some(v(&["thunar", "/home/u/Downloads"])));
        assert_eq!(exec_argv("nautilus --new-window", t), Some(v(&["nautilus", "--new-window", "/home/u/Downloads"])));
        assert_eq!(
            exec_argv("\"/opt/my fm/fm\" --icon %i 100%% %f", t),
            Some(v(&["/opt/my fm/fm", "--icon", "100%", "/home/u/Downloads"]))
        );
        assert_eq!(exec_argv("\"unterminated", t), None);
        assert_eq!(exec_argv("", t), None);
    }

    #[cfg(unix)]
    #[test]
    fn file_uris() {
        assert_eq!(file_uri(Path::new("/home/u/a b%.txt")), "file:///home/u/a%20b%25.txt");
        assert_eq!(file_uri(Path::new("/tmp/ä")), "file:///tmp/%C3%A4");
    }
}
