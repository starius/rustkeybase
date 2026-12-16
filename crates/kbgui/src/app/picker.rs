//! The in-app file browser: choosing files to attach and where to save an attachment, for
//! systems without an xdg-desktop-portal (QubesOS AppVMs, minimal window managers).
//!
//! `RUSTKEYBASE_FILE_DIALOG` picks the dialog: `portal` (the desktop's own, through the portal),
//! `builtin` (this one) or unset: the portal when its D-Bus service is running or activatable,
//! else this one. The browser only lists directories; it never opens or reads files.

use std::path::{Path, PathBuf};

use iced::Task;
use iced::widget::operation;

use super::*;

pub const LOCATION_ID: &str = "file-picker-location";
pub const FILENAME_ID: &str = "file-picker-filename";
/// Entries listed per directory; the rest are counted, not shown.
const MAX_ENTRIES: usize = 2000;
/// Directory entries examined at most (hidden ones included).
const MAX_SCAN: usize = 20_000;

#[derive(Debug, Clone, PartialEq)]
pub enum PickMode {
    /// Files to attach (any number).
    Open,
    /// Where to save the attachment `id` of `conv`.
    Save(ConvId, MsgId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Dir,
    File,
    /// Sockets, devices, broken links: shown, not selectable.
    Other,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub path: PathBuf,
    pub kind: Kind,
    pub symlink: bool,
    pub hidden: bool,
    pub size: u64,
}

/// One directory read: its entries (directories first, then by name) and how many more
/// there were.
#[derive(Debug, Clone)]
pub struct Listing {
    pub entries: Vec<Entry>,
    pub more: usize,
}

#[derive(Debug)]
pub struct FilePicker {
    pub mode: PickMode,
    pub dir: PathBuf,
    pub listing: Option<Result<Listing, String>>,
    pub show_hidden: bool,
    /// The path box (shows the current directory; Enter goes there).
    pub location: String,
    /// The file name box (save mode).
    pub filename: String,
    /// Chosen files (open mode).
    pub selected: Vec<PathBuf>,
    pub error: Option<String>,
    /// The existing file the user is asked to replace.
    pub confirm: Option<PathBuf>,
    /// The current listing request, unique across all pickers: late listings of a directory we
    /// left, or of a picker that was closed, are dropped.
    request: u64,
}

#[derive(Debug, Clone)]
pub enum PickerMsg {
    Listed(u64, Result<Listing, String>),
    /// Click on an entry: enter a directory, (un)select a file.
    Entry(usize),
    Up,
    Home,
    Downloads,
    Location(String),
    GoLocation,
    Hidden(bool),
    Filename(String),
    /// Attach the selection / save under the file name.
    Accept,
    /// Replace the existing file (save mode).
    Replace,
    KeepFile,
    Cancel,
}

fn wrap(m: PickerMsg) -> Msg {
    Msg::Attach(AttachMsg::Picker(m))
}

/// Which file dialog to use.
async fn use_portal() -> bool {
    match std::env::var("RUSTKEYBASE_FILE_DIALOG").as_deref() {
        Ok("builtin") => false,
        Ok("portal") => true,
        Ok(other) if !other.is_empty() => {
            let _ = other;
            kbcore::log_warn!("RUSTKEYBASE_FILE_DIALOG: unknown value (builtin|portal)");
            portal_running().await
        }
        _ => portal_running().await,
    }
}

/// Whether an xdg-desktop-portal is running or can be started on the session bus.
#[cfg(all(unix, not(target_os = "macos")))]
async fn portal_running() -> bool {
    let probe = async {
        // Fixed texts only: they are logged.
        let conn = zbus::Connection::session().await.map_err(|_| "no session bus")?;
        let dbus = zbus::fdo::DBusProxy::new(&conn).await.map_err(|_| "no bus daemon")?;
        const PORTAL: &str = "org.freedesktop.portal.Desktop";
        let name = zbus::names::BusName::try_from(PORTAL).map_err(|_| "bad bus name")?;
        if dbus.name_has_owner(name).await.map_err(|_| "NameHasOwner failed")? {
            return Ok(true);
        }
        let names = dbus.list_activatable_names().await.map_err(|_| "ListActivatableNames failed")?;
        Ok::<_, &'static str>(names.iter().any(|n| n.as_str() == PORTAL))
    };
    match tokio::time::timeout(std::time::Duration::from_secs(3), probe).await {
        Ok(Ok(true)) => true,
        Ok(Ok(false)) => {
            kbcore::log_info!("no xdg-desktop-portal: using the built-in file browser");
            false
        }
        Ok(Err(e)) => {
            kbcore::log_warn!("checking for the xdg-desktop-portal failed ({e}): using the built-in file browser");
            false
        }
        Err(_) => {
            kbcore::log_warn!("checking for the xdg-desktop-portal timed out: using the built-in file browser");
            false
        }
    }
}

/// Elsewhere rfd uses the system's own dialogs.
#[cfg(not(all(unix, not(target_os = "macos"))))]
async fn portal_running() -> bool {
    true
}

/// "Open file(s)": the portal's dialog, or ours.
pub(super) async fn choose_files(start: PathBuf) -> AttachMsg {
    if !use_portal().await {
        return AttachMsg::ShowPicker(PickMode::Open);
    }
    let files = rfd::AsyncFileDialog::new()
        .set_title("Attach files")
        .set_directory(start)
        .pick_files()
        .await;
    if files.is_none() {
        kbcore::log_info!("the portal file dialog returned nothing (cancelled or failed)");
    }
    AttachMsg::Picked(
        files
            .unwrap_or_default()
            .iter()
            .map(|f| f.path().to_path_buf())
            .collect(),
    )
}

/// "Save as": the portal's dialog, or ours.
pub(super) async fn choose_save(conv: ConvId, id: MsgId, dir: PathBuf, name: String) -> AttachMsg {
    if !use_portal().await {
        return AttachMsg::ShowPicker(PickMode::Save(conv, id));
    }
    let f = rfd::AsyncFileDialog::new()
        .set_title("Save attachment")
        .set_directory(dir)
        .set_file_name(name)
        .save_file()
        .await;
    if f.is_none() {
        kbcore::log_info!("the portal save dialog returned nothing (cancelled or failed)");
    }
    // The portal's dialog asked before replacing an existing file.
    AttachMsg::SaveTo(conv, id, f.map(|f| f.path().to_path_buf()), SaveMode::Replace)
}

/// Read `dir` (on the blocking pool): at most [`MAX_ENTRIES`] entries, hidden ones only with
/// `hidden`. Symlinks are followed to show what they point to.
fn list(dir: &Path, hidden: bool) -> Result<Listing, String> {
    let rd = std::fs::read_dir(dir).map_err(|e| {
        kbcore::log_warn!("listing a directory failed: io: {:?}", e.kind());
        format!("Can't open this folder: {}", io_reason(&e))
    })?;
    let mut entries = Vec::new();
    let mut more = 0;
    for e in rd.take(MAX_SCAN).flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let is_hidden = name.starts_with('.');
        if is_hidden && !hidden {
            continue;
        }
        if entries.len() >= MAX_ENTRIES {
            more += 1;
            continue;
        }
        let path = e.path();
        let symlink = e.file_type().is_ok_and(|t| t.is_symlink());
        let (kind, size) = match std::fs::metadata(&path) {
            Ok(m) if m.is_dir() => (Kind::Dir, 0),
            Ok(m) if m.is_file() => (Kind::File, m.len()),
            _ => (Kind::Other, 0),
        };
        entries.push(Entry {
            name,
            path,
            kind,
            symlink,
            hidden: is_hidden,
            size,
        });
    }
    entries.sort_by(|a, b| {
        (a.kind != Kind::Dir)
            .cmp(&(b.kind != Kind::Dir))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(Listing {
        entries,
        more,
    })
}

fn io_reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "it doesn't exist".into(),
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        std::io::ErrorKind::NotADirectory => "not a folder".into(),
        k => format!("{k}"),
    }
}

/// A typed path: `~` and `~/…` are the home directory; relative paths are taken from `base`.
pub fn expand(typed: &str, base: &Path) -> PathBuf {
    let typed = typed.trim();
    let home = dirs::home_dir();
    let p = match (typed, &home) {
        ("~", Some(h)) => h.clone(),
        (t, Some(h)) if t.starts_with("~/") => h.join(&t[2..]),
        (t, _) => PathBuf::from(t),
    };
    if p.is_absolute() { p } else { base.join(p) }
}

/// A file name typed in the save box: one plain path component.
pub fn valid_filename(name: &str) -> Result<&str, &'static str> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Type a file name.");
    }
    if name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err("The file name can't contain / or be . or ..");
    }
    Ok(name)
}

pub fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

impl FilePicker {
    fn new(mode: PickMode, dir: PathBuf, filename: String) -> FilePicker {
        FilePicker {
            mode,
            location: dir.display().to_string(),
            dir,
            listing: None,
            show_hidden: false,
            filename,
            selected: vec![],
            error: None,
            confirm: None,
            request: 0,
        }
    }

    pub fn entries(&self) -> &[Entry] {
        match &self.listing {
            Some(Ok(l)) => &l.entries,
            _ => &[],
        }
    }

    /// Go to `dir` and list it.
    fn go(&mut self, dir: PathBuf) -> Task<Msg> {
        // Process-wide: a closed picker's late listing never matches a new picker's request.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        self.request = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.dir = dir.clone();
        self.location = dir.display().to_string();
        self.listing = None;
        self.error = None;
        self.confirm = None;
        let (req, hidden) = (self.request, self.show_hidden);
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || list(&dir, hidden))
                    .await
                    .unwrap_or_else(|e| Err(format!("Listing failed: {e}")))
            },
            move |r| wrap(PickerMsg::Listed(req, r)),
        )
    }

    fn reload(&mut self) -> Task<Msg> {
        self.go(self.dir.clone())
    }
}

impl App {
    /// Open the built-in browser.
    pub(super) fn show_picker(&mut self, mode: PickMode) -> Task<Msg> {
        let (dir, name) = match &mode {
            PickMode::Open => (
                self.files.last_dir.clone().unwrap_or_else(home_dir),
                String::new(),
            ),
            PickMode::Save(conv, id) => {
                let name = match self.msg(conv, *id).map(|m| &m.body) {
                    Some(Body::Attachment(a)) => attach::safe_filename(&a.filename),
                    _ => return Task::none(),
                };
                let dir = self
                    .files
                    .last_save_dir
                    .clone()
                    .unwrap_or_else(attach::downloads_dir);
                (dir, name)
            }
        };
        let dir = if dir.is_dir() { dir } else { home_dir() };
        let save = matches!(mode, PickMode::Save(..));
        let mut p = FilePicker::new(mode, dir, name);
        p.show_hidden = self.ui.show_hidden_files;
        let task = p.reload();
        self.files.picker = Some(p);
        Task::batch([
            task,
            operation::focus(if save { FILENAME_ID } else { LOCATION_ID }),
        ])
    }

    pub(super) fn on_picker(&mut self, m: PickerMsg) -> Task<Msg> {
        let Some(p) = &mut self.files.picker else {
            return Task::none();
        };
        match m {
            PickerMsg::Listed(req, r) => {
                if req == p.request {
                    p.listing = Some(r);
                }
            }
            PickerMsg::Entry(i) => {
                let Some(e) = p.entries().get(i).cloned() else {
                    return Task::none();
                };
                match (e.kind, &p.mode) {
                    (Kind::Dir, _) => return p.go(e.path),
                    (Kind::File, PickMode::Open) => {
                        if let Some(at) = p.selected.iter().position(|s| *s == e.path) {
                            p.selected.remove(at);
                        } else {
                            p.selected.push(e.path);
                        }
                        p.error = None;
                    }
                    (Kind::File, PickMode::Save(..)) => {
                        p.filename = e.name;
                        p.error = None;
                        p.confirm = None;
                    }
                    (Kind::Other, _) => p.error = Some("Not a regular file or folder.".into()),
                }
            }
            PickerMsg::Up => {
                if let Some(parent) = p.dir.parent().map(Path::to_path_buf) {
                    return p.go(parent);
                }
            }
            PickerMsg::Home => return p.go(home_dir()),
            PickerMsg::Downloads => {
                let d = attach::downloads_dir();
                return p.go(if d.is_dir() { d } else { home_dir() });
            }
            PickerMsg::Location(s) => {
                p.location = s;
                p.error = None;
            }
            PickerMsg::GoLocation => {
                let target = expand(&p.location, &p.dir);
                match std::fs::metadata(&target) {
                    Ok(m) if m.is_dir() => return p.go(target),
                    Ok(m) if m.is_file() && p.mode == PickMode::Open => {
                        self.files.last_dir = target.parent().map(Path::to_path_buf);
                        self.files.picker = None;
                        return Task::done(Msg::Attach(AttachMsg::Picked(vec![target])));
                    }
                    Ok(_) => p.error = Some("Not a folder.".into()),
                    Err(e) => p.error = Some(format!("Can't open it: {}", io_reason(&e))),
                }
            }
            PickerMsg::Hidden(on) => {
                p.show_hidden = on;
                self.ui.show_hidden_files = on;
                crate::settings::save(self.ui);
                return p.reload();
            }
            PickerMsg::Filename(s) => {
                p.filename = s;
                p.error = None;
                p.confirm = None;
            }
            PickerMsg::Accept => match p.mode.clone() {
                PickMode::Open => {
                    if p.selected.is_empty() {
                        p.error = Some("Choose one or more files.".into());
                        return Task::none();
                    }
                    let files = std::mem::take(&mut p.selected);
                    self.files.last_dir = Some(p.dir.clone());
                    self.files.picker = None;
                    return Task::done(Msg::Attach(AttachMsg::Picked(files)));
                }
                PickMode::Save(conv, id) => {
                    let name = match valid_filename(&p.filename) {
                        Ok(n) => n.to_string(),
                        Err(e) => {
                            p.error = Some(e.into());
                            return Task::none();
                        }
                    };
                    let dest = p.dir.join(&name);
                    match std::fs::symlink_metadata(&dest) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Ok(m) if m.is_dir() => {
                            p.error = Some("A folder with this name exists.".into());
                            return Task::none();
                        }
                        Ok(_) => {
                            p.confirm = Some(dest);
                            return Task::none();
                        }
                        Err(e) => {
                            p.error = Some(format!("Can't save there: {}", io_reason(&e)));
                            return Task::none();
                        }
                    }
                    // Created atomically: never overwrites a file that appeared since.
                    return self.picker_save(conv, id, dest, SaveMode::New);
                }
            },
            PickerMsg::Replace => {
                if let (Some(dest), PickMode::Save(conv, id)) = (p.confirm.take(), p.mode.clone()) {
                    return self.picker_save(conv, id, dest, SaveMode::Replace);
                }
            }
            PickerMsg::KeepFile => p.confirm = None,
            PickerMsg::Cancel => self.files.picker = None,
        }
        Task::none()
    }

    fn picker_save(&mut self, conv: ConvId, id: MsgId, dest: PathBuf, mode: SaveMode) -> Task<Msg> {
        self.files.last_save_dir = dest.parent().map(Path::to_path_buf);
        self.files.picker = None;
        Task::done(Msg::Attach(AttachMsg::SaveTo(conv, id, Some(dest), mode)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_sorts_dirs_first_and_hides_dotfiles() {
        let d = std::env::temp_dir().join(format!("kbgui-picker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("zdir")).unwrap();
        std::fs::create_dir_all(d.join("Adir")).unwrap();
        std::fs::write(d.join("b.txt"), b"12345").unwrap();
        std::fs::write(d.join("a.txt"), b"").unwrap();
        std::fs::write(d.join(".hidden"), b"").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join("zdir"), d.join("link")).unwrap();
            std::os::unix::fs::symlink(d.join("missing"), d.join("broken")).unwrap();
        }
        let l = list(&d, false).unwrap();
        let names: Vec<_> = l.entries.iter().map(|e| e.name.as_str()).collect();
        #[cfg(unix)]
        assert_eq!(names, ["Adir", "link", "zdir", "a.txt", "b.txt", "broken"]);
        let link = l.entries.iter().find(|e| e.name == "link");
        #[cfg(unix)]
        assert!(link.is_some_and(|e| e.symlink && e.kind == Kind::Dir));
        assert_eq!(l.entries.iter().find(|e| e.name == "b.txt").unwrap().size, 5);
        assert!(list(&d, true).unwrap().entries.iter().any(|e| e.name == ".hidden"));
        assert!(list(&d.join("nope"), false).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn listing_is_bounded() {
        let d = std::env::temp_dir().join(format!("kbgui-picker-many-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for i in 0..MAX_ENTRIES + 5 {
            std::fs::write(d.join(format!("f{i}")), b"").unwrap();
        }
        let l = list(&d, false).unwrap();
        assert_eq!((l.entries.len(), l.more), (MAX_ENTRIES, 5));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn save_asks_before_replacing_and_open_toggles_files() {
        let d = std::env::temp_dir().join(format!("kbgui-picker-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("taken.txt"), b"old").unwrap();
        let (mut a, _) = App::new(crate::backend::Handle(std::sync::Arc::new(
            crate::mock::MockBackend::new(),
        )));
        let conv = ConvId("c".into());
        let save = PickMode::Save(conv.clone(), 7);
        a.files.picker = Some(FilePicker::new(save.clone(), d.clone(), "new.txt".into()));
        // A free name saves at once.
        let _ = a.on_picker(PickerMsg::Accept);
        assert!(a.files.picker.is_none());
        assert_eq!(a.files.last_save_dir.as_deref(), Some(d.as_path()));
        // An existing file asks first; keeping it saves nothing.
        a.files.picker = Some(FilePicker::new(save.clone(), d.clone(), "taken.txt".into()));
        let _ = a.on_picker(PickerMsg::Accept);
        let p = a.files.picker.as_ref().unwrap();
        assert_eq!(p.confirm.as_deref(), Some(d.join("taken.txt").as_path()));
        let _ = a.on_picker(PickerMsg::KeepFile);
        assert!(a.files.picker.as_ref().unwrap().confirm.is_none());
        let _ = a.on_picker(PickerMsg::Accept);
        let _ = a.on_picker(PickerMsg::Replace);
        assert!(a.files.picker.is_none());
        // Folders and bad names are refused.
        for name in ["sub", "a/b", ""] {
            a.files.picker = Some(FilePicker::new(save.clone(), d.clone(), name.into()));
            let _ = a.on_picker(PickerMsg::Accept);
            let p = a.files.picker.as_ref().unwrap();
            assert!(p.error.is_some() && p.confirm.is_none(), "{name}");
        }
        // Open: clicking a file toggles it; nothing chosen, nothing attached.
        let mut p = FilePicker::new(PickMode::Open, d.clone(), String::new());
        p.listing = Some(list(&d, false));
        a.files.picker = Some(p);
        let file = a.files.picker.as_ref().unwrap().entries().iter().position(|e| e.kind == Kind::File);
        let _ = a.on_picker(PickerMsg::Accept);
        assert!(a.files.picker.as_ref().unwrap().error.is_some());
        let _ = a.on_picker(PickerMsg::Entry(file.unwrap()));
        assert_eq!(a.files.picker.as_ref().unwrap().selected, [d.join("taken.txt")]);
        let _ = a.on_picker(PickerMsg::Entry(file.unwrap()));
        assert!(a.files.picker.as_ref().unwrap().selected.is_empty());
        let _ = a.on_picker(PickerMsg::Entry(file.unwrap()));
        let _ = a.on_picker(PickerMsg::Accept);
        assert!(a.files.picker.is_none());
        assert_eq!(a.files.last_dir.as_deref(), Some(d.as_path()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_closed_pickers_late_listing_is_dropped() {
        let (mut a, _) = App::new(crate::backend::Handle(std::sync::Arc::new(
            crate::mock::MockBackend::new(),
        )));
        let dir = std::env::temp_dir();
        let mut old = FilePicker::new(PickMode::Open, dir.clone(), String::new());
        let _ = old.reload();
        let stale = old.request;
        let mut new = FilePicker::new(PickMode::Open, dir.clone(), String::new());
        let _ = new.reload();
        assert_ne!(stale, new.request);
        a.files.picker = Some(new);
        let other = Listing { entries: vec![], more: 7 };
        let _ = a.on_picker(PickerMsg::Listed(stale, Ok(other)));
        assert!(a.files.picker.as_ref().unwrap().listing.is_none());
    }

    #[test]
    fn typed_paths_and_names() {
        let base = Path::new("/srv/x");
        assert_eq!(expand("/etc", base), PathBuf::from("/etc"));
        assert_eq!(expand("sub", base), PathBuf::from("/srv/x/sub"));
        if let Some(h) = dirs::home_dir() {
            assert_eq!(expand("~", base), h);
            assert_eq!(expand("~/Downloads", base), h.join("Downloads"));
        }
        assert_eq!(valid_filename(" a.txt "), Ok("a.txt"));
        assert!(valid_filename("").is_err());
        assert!(valid_filename("..").is_err());
        assert!(valid_filename("a/b").is_err());
    }
}
