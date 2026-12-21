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

#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub context: FileContext,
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
    confirm_mode: Option<SaveMode>,
    /// Number of this exact overwrite question, never reused after cancellation.
    confirmation: u64,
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
    ConfirmReplace(u64, PathBuf, bool),
    Cancel,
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
pub(super) async fn choose_files(context: FileContext, start: PathBuf) -> AttachMsg {
    if !use_portal().await {
        return AttachMsg::ShowPicker(context);
    }
    let picker = rfd::AsyncFileDialog::new().set_title("Attach files").set_directory(start);
    let files = if context.reselecting() {
        picker.pick_file().await.map(|file| vec![file])
    } else { picker.pick_files().await };
    if files.is_none() {
        kbcore::log_info!("the portal file dialog returned nothing (cancelled or failed)");
    }
    AttachMsg::Picked(
        context,
        files
            .unwrap_or_default()
            .iter()
            .map(|f| f.path().to_path_buf())
            .collect(),
    )
}

/// "Save as": the portal's dialog, or ours.
pub(super) async fn choose_save(context: FileContext, dir: PathBuf, name: String) -> AttachMsg {
    if !use_portal().await {
        return AttachMsg::ShowPicker(context);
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
    chosen_save(context, f.map(|f| f.path().to_path_buf()))
}

/// Bind portal consent to the selected destination, before queuing the callback.
pub(super) fn chosen_save(context: FileContext, destination: Option<PathBuf>) -> AttachMsg {
    let Some(destination) = destination else { return AttachMsg::SaveTo(context, None, SaveMode::New); };
    match SaveMode::for_destination(&destination) {
        Ok(mode) => AttachMsg::SaveTo(context, Some(destination), mode),
        Err(_) => {
            // Keep the original callback identity so the fallback can be admitted.
            AttachMsg::ShowPicker(context)
        }
    }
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
    fn new(context: FileContext, dir: PathBuf, filename: String) -> FilePicker {
        FilePicker {
            mode: context.mode.clone(),
            context,
            location: dir.display().to_string(),
            dir,
            listing: None,
            show_hidden: false,
            filename,
            selected: vec![],
            error: None,
            confirm: None,
            confirm_mode: None,
            confirmation: 0,
            request: 0,
        }
    }

    /// Bind every picker callback to this opening and directory listing.
    pub fn message(&self, m: PickerMsg) -> Msg {
        Msg::Attach(AttachMsg::Picker(self.context.clone(), self.request, m))
    }

    /// Confirm only the exact destination and overwrite question currently shown.
    pub fn overwrite_message(&self, replace: bool) -> Option<Msg> {
        Some(self.message(PickerMsg::ConfirmReplace(self.confirmation, self.confirm.clone()?, replace)))
    }

    fn ask_replace(&mut self, destination: PathBuf) {
        self.confirm = None;
        self.confirm_mode = None;
        let mode = match SaveMode::for_destination(&destination) {
            Ok(mode @ SaveMode::ReplaceConfirmed(_)) => mode,
            _ => {
                self.error = Some("The destination changed. Choose Save again.".into());
                return;
            }
        };
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        self.confirmation = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.confirm_mode = Some(mode);
        self.confirm = Some(destination);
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
        let context = self.context.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || list(&dir, hidden))
                    .await
                    .unwrap_or_else(|e| Err(format!("Listing failed: {e}")))
            },
            move |r| Msg::Attach(AttachMsg::Picker(context.clone(), req, PickerMsg::Listed(req, r))),
        )
    }

    fn reload(&mut self) -> Task<Msg> {
        self.go(self.dir.clone())
    }
}

impl App {
    /// Open the built-in browser.
    pub(super) fn show_picker(&mut self, context: FileContext) -> Task<Msg> {
        if !self.current_file_context(&context) || self.selected.as_ref() != Some(&context.conv) {
            return Task::none();
        }
        self.native_picker_finished();
        let (dir, name) = match &context.mode {
            PickMode::Open => (
                self.files.last_dir.clone().unwrap_or_else(home_dir),
                String::new(),
            ),
            PickMode::Save(conv, id) => {
                if let Some(path) = &context.save_path {
                    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
                    let dir = path.parent().map(Path::to_path_buf).unwrap_or_else(attach::downloads_dir);
                    (dir, name)
                } else {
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
            }
        };
        let dir = if dir.is_dir() { dir } else { home_dir() };
        let save = matches!(context.mode, PickMode::Save(..));
        let mut p = FilePicker::new(context, dir, name);
        p.show_hidden = self.ui.show_hidden_files;
        let task = p.reload();
        self.files.picker = Some(p);
        Task::batch([
            task,
            operation::focus(if save { FILENAME_ID } else { LOCATION_ID }),
        ])
    }

    pub(super) fn on_picker(&mut self, context: FileContext, request: u64, m: PickerMsg) -> Task<Msg> {
        if !self.current_file_context(&context)
            || (self.selected.as_ref() != Some(&context.conv) && !matches!(&m, PickerMsg::Cancel))
        {
            return Task::none();
        }
        let Some(p) = self.files.picker.as_mut().filter(|p| p.context == context && p.request == request) else {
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
                        return Task::done(Msg::Attach(AttachMsg::Picked(context, vec![target])));
                    }
                    Ok(_) => p.error = Some("Not a folder.".into()),
                    Err(e) => p.error = Some(format!("Can't open it: {}", io_reason(&e))),
                }
            }
            PickerMsg::Hidden(on) => {
                p.show_hidden = on;
                self.ui.show_hidden_files = on;
                let reload = p.reload();
                self.save_ui();
                return reload;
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
                    return Task::done(Msg::Attach(AttachMsg::Picked(context, files)));
                }
                PickMode::Save(_, _) => {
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
                            p.ask_replace(dest);
                            return Task::none();
                        }
                        Err(e) => {
                            p.error = Some(format!("Can't save there: {}", io_reason(&e)));
                            return Task::none();
                        }
                    }
                    // Created atomically: never overwrites a file that appeared since.
                    return self.picker_save(context, dest, SaveMode::New);
                }
            },
            PickerMsg::ConfirmReplace(id, destination, replace) => {
                if p.confirmation != id || p.confirm.as_ref() != Some(&destination) {
                    return Task::none();
                }
                p.confirm = None;
                if replace && matches!(p.mode, PickMode::Save(..)) {
                    let Some(mode) = p.confirm_mode.take() else { return Task::none(); };
                    if SaveMode::for_destination(&destination).ok() != Some(mode) {
                        p.ask_replace(destination);
                        p.error = Some("The destination changed. Confirm its replacement again.".into());
                        return Task::none();
                    }
                    return self.picker_save(context, destination, mode);
                }
            }
            PickerMsg::Cancel => { self.close_file_picker(); }
        }
        Task::none()
    }

    fn picker_save(&mut self, context: FileContext, dest: PathBuf, mode: SaveMode) -> Task<Msg> {
        self.files.last_save_dir = dest.parent().map(Path::to_path_buf);
        self.files.picker = None;
        Task::done(Msg::Attach(AttachMsg::SaveTo(context, Some(dest), mode)))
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

    fn app() -> App {
        let (mut a, _) = App::new(crate::backend::Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        a.selected = Some(ConvId("c".into()));
        a
    }

    #[test]
    fn hidden_files_preference_survives_restart_only_in_its_account() {
        use crate::settings::UiSettings;
        use std::os::unix::fs::DirBuilderExt;
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let root = std::env::temp_dir().join(format!("kbgui-picker-settings-{}", u128::from_le_bytes(random)));
        std::fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let account = root.join("account");
        let other = root.join("other");
        let unchanged = UiSettings { search_regex: true, ..Default::default() };
        unchanged.save_to(&other).unwrap();
        let backend = crate::backend::Handle(std::sync::Arc::new(crate::mock::MockBackend::new_account()));
        let (mut a, _) = App::new_embedded(backend.clone(), iced::window::Id::unique(), Some(account.clone()));
        drop(a.enter_main(Account { username: "me".into() }));
        a.selected = Some(ConvId("c".into()));
        install(&mut a, PickMode::Open, root.clone(), String::new());
        send(&mut a, PickerMsg::Hidden(true));
        crate::settings::flush();
        assert!(UiSettings::load_from(&account).show_hidden_files);
        assert_eq!(UiSettings::load_from(&other), unchanged);
        let (restarted, _) = App::new_embedded(backend, iced::window::Id::unique(), Some(account));
        assert!(restarted.ui.show_hidden_files);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn install(a: &mut App, mode: PickMode, dir: PathBuf, name: String) {
        if mode == PickMode::Open && a.files.dialog.is_none() {
            let _ = a.on_attach(AttachMsg::Open);
        }
        let context = a.file_context(mode).unwrap();
        let mut p = FilePicker::new(context, dir, name);
        let _ = p.reload();
        a.files.picker = Some(p);
    }

    fn send(a: &mut App, m: PickerMsg) {
        let message = a.files.picker.as_ref().unwrap().message(m);
        let _ = a.update(message);
    }

    fn confirm(a: &mut App, replace: bool) {
        let message = a.files.picker.as_ref().unwrap().overwrite_message(replace).unwrap();
        let _ = a.update(message);
    }

    #[test]
    fn save_asks_before_replacing_and_open_toggles_files() {
        let d = std::env::temp_dir().join(format!("kbgui-picker-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("taken.txt"), b"old").unwrap();
        let mut a = app();
        let save = PickMode::Save(ConvId("c".into()), 7);
        install(&mut a, save.clone(), d.clone(), "new.txt".into());
        send(&mut a, PickerMsg::Accept);
        assert!(a.files.picker.is_none());
        assert_eq!(a.files.last_save_dir.as_deref(), Some(d.as_path()));
        install(&mut a, save.clone(), d.clone(), "taken.txt".into());
        send(&mut a, PickerMsg::Accept);
        assert_eq!(a.files.picker.as_ref().unwrap().confirm.as_deref(), Some(d.join("taken.txt").as_path()));
        confirm(&mut a, false);
        assert!(a.files.picker.as_ref().unwrap().confirm.is_none());
        send(&mut a, PickerMsg::Accept);
        confirm(&mut a, true);
        assert!(a.files.picker.is_none());
        for name in ["sub", "a/b", ""] {
            install(&mut a, save.clone(), d.clone(), name.into());
            send(&mut a, PickerMsg::Accept);
            let p = a.files.picker.as_ref().unwrap();
            assert!(p.error.is_some() && p.confirm.is_none(), "{name}");
        }
        install(&mut a, PickMode::Open, d.clone(), String::new());
        a.files.picker.as_mut().unwrap().listing = Some(list(&d, false));
        let file = a.files.picker.as_ref().unwrap().entries().iter().position(|e| e.kind == Kind::File).unwrap();
        send(&mut a, PickerMsg::Accept);
        assert!(a.files.picker.as_ref().unwrap().error.is_some());
        send(&mut a, PickerMsg::Entry(file));
        assert_eq!(a.files.picker.as_ref().unwrap().selected, [d.join("taken.txt")]);
        send(&mut a, PickerMsg::Entry(file));
        assert!(a.files.picker.as_ref().unwrap().selected.is_empty());
        send(&mut a, PickerMsg::Entry(file));
        send(&mut a, PickerMsg::Accept);
        assert!(a.files.picker.is_none());
        assert_eq!(a.files.last_dir.as_deref(), Some(d.as_path()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn overwrite_answers_only_authorize_the_exact_question_shown() {
        let dir = std::env::temp_dir().join(format!("kbgui-picker-overwrite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("first.txt"), b"first").unwrap();
        std::fs::write(dir.join("second.txt"), b"second").unwrap();
        let mut a = app();
        install(&mut a, PickMode::Save(ConvId("c".into()), 7), dir.clone(), "first.txt".into());
        send(&mut a, PickerMsg::Accept);
        let first = a.files.picker.as_ref().unwrap().overwrite_message(true).unwrap();
        let first_keep = a.files.picker.as_ref().unwrap().overwrite_message(false).unwrap();
        send(&mut a, PickerMsg::Filename("second.txt".into()));
        send(&mut a, PickerMsg::Accept);
        let _ = a.update(first.clone());
        let _ = a.update(first_keep);
        assert_eq!(a.files.picker.as_ref().unwrap().confirm.as_deref(), Some(dir.join("second.txt").as_path()));
        assert!(a.files.downloads.is_empty());
        // Cancel and ask for the first path again: the old consent still does not apply.
        confirm(&mut a, false);
        send(&mut a, PickerMsg::Filename("first.txt".into()));
        send(&mut a, PickerMsg::Accept);
        let _ = a.update(first);
        assert!(a.files.picker.is_some());
        assert_eq!(a.files.picker.as_ref().unwrap().confirm.as_deref(), Some(dir.join("first.txt").as_path()));
        confirm(&mut a, true);
        assert!(a.files.picker.is_none(), "fresh consent still accepts the chosen destination");
        assert_eq!(std::fs::read(dir.join("first.txt")).unwrap(), b"first");
        assert_eq!(std::fs::read(dir.join("second.txt")).unwrap(), b"second");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn changed_destinations_require_a_new_overwrite_question() {
        let directory = std::env::temp_dir().join(format!("kbgui-picker-version-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        let destination = directory.join("report.txt");
        std::fs::write(&destination, b"old version").unwrap();
        let mut a = app();
        install(&mut a, PickMode::Save(ConvId("c".into()), 7), directory.clone(), "report.txt".into());
        send(&mut a, PickerMsg::Accept);
        let old = a.files.picker.as_ref().unwrap().overwrite_message(true).unwrap();
        std::fs::write(&destination, b"changed version while the question is open").unwrap();
        drop(a.update(old.clone()));
        assert!(a.files.picker.as_ref().unwrap().error.is_some());
        assert!(a.files.downloads.is_empty());
        drop(a.update(old));
        assert!(a.files.picker.is_some(), "old consent cannot answer the replacement question");
        confirm(&mut a, true);
        assert!(a.files.picker.is_none());
        assert_eq!(std::fs::read(destination).unwrap(), b"changed version while the question is open");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn native_save_choices_reserve_new_names_and_bind_existing_versions() {
        let directory = std::env::temp_dir().join(format!("kbgui-native-version-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        let destination = directory.join("report.txt");
        let mut a = app();
        let context = a.file_context(PickMode::Save(ConvId("c".into()), 7)).unwrap();
        assert!(matches!(chosen_save(context.clone(), Some(destination.clone())), AttachMsg::SaveTo(_, Some(_), SaveMode::New)));
        std::fs::write(&destination, b"version selected by the portal").unwrap();
        let AttachMsg::SaveTo(_, Some(_), mode @ SaveMode::ReplaceConfirmed(_)) = chosen_save(context, Some(destination.clone())) else {
            panic!("the portal's existing destination must carry its version");
        };
        std::fs::write(&destination, b"another save before the result is handled").unwrap();
        assert!(kbcore::attachments::OutputFile::create(&destination, mode).await.is_err());
        assert_eq!(std::fs::read(destination).unwrap(), b"another save before the result is handled");
        let mut context = a.file_context(PickMode::Save(ConvId("c".into()), 7)).unwrap();
        context.save_path = Some(directory.join("suggested.txt"));
        a.files.picking = Some(context.clone());
        let AttachMsg::ShowPicker(fallback) = chosen_save(context.clone(), Some(directory.clone())) else {
            panic!("a directory is not a save destination");
        };
        assert_eq!(fallback, context, "fallback keeps the exact outstanding chooser identity");
        drop(a.on_attach(AttachMsg::ShowPicker(fallback)));
        assert!(a.files.picker.is_some());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn stale_picker_callbacks_cannot_change_a_new_opening_or_directory() {
        let mut a = app();
        let dir = std::env::temp_dir();
        install(&mut a, PickMode::Open, dir.clone(), String::new());
        let old = a.files.picker.as_ref().unwrap().message(PickerMsg::Listed(
            a.files.picker.as_ref().unwrap().request, Ok(Listing { entries: vec![], more: 7 }),
        ));
        let close = a.files.picker.as_ref().unwrap().message(PickerMsg::Cancel);
        let _ = a.update(close.clone());
        install(&mut a, PickMode::Open, dir.clone(), String::new());
        let _ = a.update(old);
        let _ = a.update(close);
        assert!(a.files.picker.as_ref().unwrap().listing.is_none(), "late listing ignored and late close does not close the new picker");
        let entry = Entry { name: "sensitive.txt".into(), path: dir.join("sensitive.txt"), kind: Kind::File, symlink: false, hidden: false, size: 0 };
        let p = a.files.picker.as_mut().unwrap();
        p.listing = Some(Ok(Listing { entries: vec![entry.clone()], more: 0 }));
        let old_click = p.message(PickerMsg::Entry(0));
        let old_accept = p.message(PickerMsg::Accept);
        let _ = p.go(dir.clone());
        p.listing = Some(Ok(Listing { entries: vec![entry], more: 0 }));
        let _ = a.update(old_click);
        let _ = a.update(old_accept);
        assert!(a.files.picker.as_ref().unwrap().selected.is_empty(), "a click from an older listing cannot select a new file at the same row");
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
