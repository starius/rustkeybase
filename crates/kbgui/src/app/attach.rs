//! Attachments: inline previews, downloads, the attach dialog and uploads.
//!
//! Previews are decrypted and decoded in memory only (dropped on lock). Downloads go to the
//! Downloads folder, or to a file chosen in the save dialog; uploads come from the file
//! dialog, a typed path, or files dropped onto the window. The dialogs are the desktop's
//! (through the xdg-desktop-portal) or, without a portal, the built-in browser
//! ([`super::picker`]). For tests, `RUSTKEYBASE_TEST_PICK_FILE` (paths separated by the OS
//! path separator) replaces the open dialog and `RUSTKEYBASE_TEST_SAVE_PATH` the save dialog.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use iced::Task;
use iced::futures::StreamExt;
use iced::widget::{image, operation};

use super::picker::{self, FilePicker, PickMode, PickerMsg};
use super::*;

pub const CAPTION_ID: &str = "attach-caption";
/// Previews fetched and decoded at a time.
const PREVIEWS_IN_FLIGHT: usize = 4;
/// Decoded preview pixels kept in memory; beyond this, previews of other conversations are
/// dropped (and fetched again when shown), then new ones are not shown.
const MAX_PREVIEW_BYTES: u64 = 192 * 1024 * 1024;

/// A preview image of an attachment message.
#[derive(Debug, Clone)]
pub enum Preview {
    Loading,
    Ready(image::Handle, u32, u32),
    /// The visible working set exhausted the budget. Retry after leaving the view,
    /// rather than starting an immediate fetch/fail loop on every update.
    Deferred,
    Failed,
}

#[derive(Debug)]
pub enum Download {
    Running {
        request: u64,
        target: DownloadTarget,
        done: u64,
        total: u64,
        handle: iced::task::Handle,
    },
    Saved(PathBuf),
    Failed { request: u64, target: DownloadTarget, error: String },
}

#[derive(Debug, Clone)]
pub struct DownloadTarget {
    dest: PathBuf,
    mode: SaveMode,
    create_directory: bool,
}

#[derive(Debug)]
pub struct Upload {
    pub id: OutboxId,
    pub path: PathBuf,
    pub title: String,
    pub done: u64,
    pub total: u64,
    pub error: Option<String>,
    pub(super) version: Option<FileVersion>,
    handle: Option<iced::task::Handle>,
}

impl Upload {
    pub(super) fn delivery_pending(&self) -> bool { self.handle.is_some() && self.error.is_none() }

    pub(super) fn recovered(saved: &kbcore::recovery::Upload) -> Self {
        Self { id: OutboxId(saved.id), path: saved.path.clone(), title: saved.title.expose().to_string(),
            done: 0, total: saved.version.map_or(0, FileVersion::size),
            error: Some("Delivery was not confirmed before lock or exit. Check chat history, then Retry or Cancel.".into()),
            version: saved.version, handle: None }
    }
    pub fn filename(&self) -> String {
        self.path
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// The attach dialog: files to send into `conv`, one caption each.
#[derive(Debug)]
pub struct Dialog {
    /// A unique opening, never reused across sessions.
    epoch: u64,
    source_revision: u64,
    pub conv: ConvId,
    pub files: Vec<(PathBuf, String)>,
    pub index: usize,
    /// A path typed by hand (when no file dialog is available).
    pub path: String,
    pub error: Option<String>,
    /// Previews of the chosen images (decoded on the bounded pool); `None` while loading,
    /// absent when there is none.
    pub previews: HashMap<PathBuf, Option<image::Handle>>,
    pub(super) versions: HashMap<PathBuf, FileVersion>,
    preview_handle: Option<iced::task::Handle>,
}

impl Drop for Dialog {
    fn drop(&mut self) {
        if let Some(handle) = self.preview_handle.take() { handle.abort(); }
    }
}

/// All attachment state of a session.
#[derive(Debug, Default)]
pub struct Files {
    pub previews: HashMap<(ConvId, MsgId), Preview>,
    /// Decoded bytes held by `previews`.
    preview_bytes: u64,
    pub downloads: HashMap<(ConvId, MsgId), Download>,
    pub uploads: HashMap<ConvId, Vec<Upload>>,
    pub dialog: Option<Dialog>,
    /// Unsent selections belonging to chats outside the visible account/chat.
    /// Decoded pixels and chooser callbacks are never retained here.
    pub(super) drafts: HashMap<ConvId, Dialog>,
    /// The built-in file browser, when open.
    pub picker: Option<FilePicker>,
    /// The one native/built-in picker whose result may still be accepted.
    pub(super) picking: Option<FileContext>,
    /// Best-effort cancellation of the native chooser future; context guards still apply
    /// because closing a portal window on future cancellation depends on the desktop.
    picking_handle: Option<iced::task::Handle>,
    /// Where the browser last attached from / saved to.
    pub last_dir: Option<PathBuf>,
    pub last_save_dir: Option<PathBuf>,
}

/// The immutable intent of a native or built-in file dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContext {
    session: u64,
    request: u64,
    pub(super) conv: ConvId,
    pub(super) mode: PickMode,
    dialog: Option<u64>,
    pub(super) save_path: Option<PathBuf>,
    reselect: Option<DialogContext>,
}

impl FileContext {
    pub(super) fn reselecting(&self) -> bool { self.reselect.is_some() }
}

/// The exact attachment and caption that produced a dialog callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogContext {
    epoch: u64,
    index: usize,
    source_revision: u64,
}

#[derive(Debug, Clone)]
pub enum AttachMsg {
    Dialog(DialogContext, Box<AttachMsg>),
    /// The composer's attach button: open the dialog and the native picker.
    Open,
    Picked(FileContext, Vec<PathBuf>),
    Dropped(PathBuf),
    Path(String),
    AddPath,
    Browse,
    /// Replace the current attachment, preserving its caption.
    Reselect,
    /// Open the built-in file browser.
    ShowPicker(FileContext),
    Picker(FileContext, u64, PickerMsg),
    Caption(String),
    /// Review the next file, or send every staged file after the last.
    Next,
    SendAll,
    Cancel,
    Download(MsgId),
    RetryDownload(ConvId, MsgId, u64),
    SaveAs(MsgId),
    /// Save to this path (`None`: cancelled). `Replace` only with the user's consent to
    /// overwrite (the portal's dialog asks itself; ours asks when the file exists).
    SaveTo(FileContext, Option<PathBuf>, SaveMode),
    LocalPreview(u64, PathBuf, FileVersion, Option<Image>),
    CancelDownload(ConvId, MsgId, u64),
    DismissDownload(ConvId, MsgId, u64),
    ShowInFolder(PathBuf),
    CancelUpload(ConvId, OutboxId),
    RetryUpload(ConvId, OutboxId),
}

#[derive(Debug, Clone)]
pub enum AttachData {
    Preview(ConvId, MsgId, Res<Image>),
    Download(ConvId, MsgId, u64, Transfer<PathBuf>),
    Upload(ConvId, OutboxId, Box<Transfer<ChatMessage>>),
}

fn wrap(m: AttachMsg) -> Msg {
    Msg::Attach(m)
}

/// A filename from a message, safe to create in a directory on any platform: a single
/// normal path component, no drive/stream prefixes (`:`), no characters Windows refuses,
/// no reserved device names, not hidden or empty.
pub fn safe_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| {
            if matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let mut clean = clean
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .to_string();
    clean = bounded_filename(&clean);
    let stem = clean
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        clean.insert(0, '_');
        clean = bounded_filename(&clean);
    }
    let single = {
        let mut c = Path::new(&clean).components();
        matches!((c.next(), c.next()), (Some(std::path::Component::Normal(n)), None) if n == clean.as_str())
    };
    if clean.is_empty() || !single {
        "attachment".into()
    } else {
        clean
    }
}

/// Bound the default basename in UTF-8 bytes, retaining a normal extension.
fn bounded_filename(name: &str) -> String {
    const LIMIT: usize = 255;
    if name.len() <= LIMIT { return name.to_string(); }
    let prefix = |text: &str, max: usize| {
        let mut end = text.len().min(max);
        while !text.is_char_boundary(end) { end -= 1; }
        text[..end].to_string()
    };
    let path = Path::new(name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
    match path.extension().and_then(|s| s.to_str()) {
        Some(extension) => {
            let first = stem.chars().next().map_or(0, char::len_utf8);
            let extension = prefix(extension, LIMIT.saturating_sub(1 + first));
            format!("{}.{}", prefix(stem, LIMIT - 1 - extension.len()), extension)
        }
        None => prefix(stem, LIMIT),
    }
}

impl Dialog {
    pub fn message(&self, m: AttachMsg) -> Msg {
        Msg::Attach(AttachMsg::Dialog(DialogContext { epoch: self.epoch, index: self.index, source_revision: self.source_revision }, Box::new(m)))
    }

    pub(super) fn new(conv: ConvId, epoch: u64) -> Dialog {
        Dialog {
            epoch,
            source_revision: 0,
            conv,
            files: vec![],
            index: 0,
            path: String::new(),
            error: None,
            previews: HashMap::new(),
            versions: HashMap::new(),
            preview_handle: None,
        }
    }
}

/// Images the attach dialog previews (by extension; decoding sniffs the content).
pub fn is_image(path: &Path) -> bool {
    ["png", "jpg", "jpeg", "gif", "webp"]
        .iter()
        .any(|e| path.extension().is_some_and(|x| x.eq_ignore_ascii_case(e)))
}

pub(super) fn downloads_dir() -> PathBuf {
    dirs::download_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// "Open file(s)" dialog (or the test override).
fn pick_files(context: FileContext, start: PathBuf) -> Task<Msg> {
    if let Some(v) = std::env::var_os("RUSTKEYBASE_TEST_PICK_FILE") {
        let paths: Vec<PathBuf> = std::env::split_paths(&v).collect();
        return Task::done(wrap(AttachMsg::Picked(context, paths)));
    }
    Task::perform(picker::choose_files(context, start), wrap)
}

/// "Save as" dialog (or the test override).
fn pick_save(context: FileContext, dir: PathBuf, name: String) -> Task<Msg> {
    if let Some(p) = std::env::var_os("RUSTKEYBASE_TEST_SAVE_PATH") {
        return Task::done(wrap(picker::chosen_save(context, Some(PathBuf::from(p)))));
    }
    Task::perform(picker::choose_save(context, dir, name), wrap)
}

impl App {
    /// Capture the current session, recipient and dialog before any asynchronous chooser work.
    pub(super) fn file_context(&mut self, mode: PickMode) -> Option<FileContext> {
        self.file_context_with_save_path(mode, None)
    }

    fn file_context_with_save_path(&mut self, mode: PickMode, save_path: Option<PathBuf>) -> Option<FileContext> {
        let session = self.session.as_ref()?.generation;
        if self.secret_clip.closing || !matches!(self.screen, Screen::Main) {
            return None;
        }
        let conv = self.selected.clone()?;
        let dialog = match &mode {
            PickMode::Open => Some(self.files.dialog.as_ref().filter(|d| d.conv == conv)?.epoch),
            PickMode::Save(target, _) if *target == conv => None,
            _ => return None,
        };
        let context = FileContext { session, request: self.req(), conv, mode, dialog, save_path, reselect: None };
        self.native_picker_finished();
        self.files.picker = None;
        self.files.picking = Some(context.clone());
        Some(context)
    }

    fn watch_file_picker(&mut self, task: Task<Msg>) -> Task<Msg> {
        let (task, handle) = task.abortable();
        self.files.picking_handle = Some(handle.abort_on_drop());
        task
    }

    pub(super) fn native_picker_finished(&mut self) {
        if let Some(handle) = self.files.picking_handle.take() {
            handle.abort();
        }
    }

    pub(super) fn current_file_context(&self, context: &FileContext) -> bool {
        !self.secret_clip.closing && matches!(self.screen, Screen::Main)
            && self.session.as_ref().is_some_and(|s| s.generation == context.session)
            && self.files.picking.as_ref() == Some(context)
            && context.dialog.is_none_or(|epoch| self.files.dialog.as_ref().is_some_and(|d| d.epoch == epoch && d.conv == context.conv))
            && context.reselect.as_ref().is_none_or(|row| self.files.dialog.as_ref().is_some_and(|d| {
                d.epoch == row.epoch && d.index == row.index && d.source_revision == row.source_revision
            }))
    }

    /// Cancel only attachment dialogs, preserving active uploads and downloads.
    pub(super) fn close_file_picker(&mut self) -> bool {
        let was_open = self.files.picker.take().is_some()
            || self.files.picking.as_ref().is_some_and(|c| matches!(c.mode, PickMode::Save(..)));
        if was_open {
            self.files.picking = None;
            self.native_picker_finished();
        }
        was_open
    }

    pub(super) fn close_attachment_dialogs(&mut self) {
        self.files.dialog = None;
        self.files.picker = None;
        self.files.picking = None;
        self.native_picker_finished();
    }

    pub(super) fn suspend_attachment_dialog(&mut self) {
        self.files.picker = None;
        self.files.picking = None;
        self.native_picker_finished();
        let Some(mut dialog) = self.files.dialog.take() else { return; };
        if let Some(handle) = dialog.preview_handle.take() { handle.abort(); }
        dialog.previews.clear();
        // Moving through the dialog does not submit anything: keep earlier files,
        // their captions and the current position when changing chats/accounts.
        if dialog.index < dialog.files.len() || !dialog.path.is_empty() {
            self.files.drafts.insert(dialog.conv.clone(), dialog);
        }
    }

    /// Restore unsent work only in its owning account/chat. A fresh epoch retires
    /// callbacks rendered before the switch, including Cancel and decoded previews.
    pub(super) fn resume_attachment_dialog(&mut self) -> Task<Msg> {
        if !self.foreground || self.suspended || self.secret_clip.closing || self.session.is_none()
            || !matches!(self.screen, Screen::Main) || self.people.tab != Tab::Chat || self.has_modal() {
            return Task::none();
        }
        let Some(conv) = self.selected.as_ref() else { return Task::none(); };
        let Some(mut dialog) = self.files.drafts.remove(conv) else { return Task::none(); };
        dialog.epoch = self.req();
        self.files.dialog = Some(dialog);
        // Keep the accepted versions until the user explicitly chooses the file
        // again; merely returning to an account cannot authorize changed bytes.
        self.upload_sources_current();
        Task::batch([self.refresh_local_preview(), operation::focus(CAPTION_ID)])
    }

    /// Run a session-scoped stream (cancelled on lock); the handle aborts it.
    fn spawn_stream<T: Send + 'static>(
        &self,
        s: TransferStream<T>,
        wrap: impl Fn(Transfer<T>) -> AttachData + Send + 'static,
    ) -> (Task<Msg>, Option<iced::task::Handle>) {
        let Some(sess) = &self.session else {
            return (Task::none(), None);
        };
        let (g, cancelled) = (sess.generation, sess.cancelled.clone());
        let st = s
            .take_until(cancelled)
            .map(move |t| Msg::Data(g, Box::new(Data::Attach(wrap(t)))));
        let (task, handle) = Task::stream(st).abortable();
        (task, Some(handle))
    }

    fn rendered_previews(&self) -> HashSet<(ConvId, MsgId)> {
        if !self.foreground || self.suspended || self.people.tab != Tab::Chat {
            return HashSet::new();
        }
        let Some(conv) = self.selected.as_ref() else { return HashSet::new(); };
        let Some(thread) = self.threads.get(conv) else { return HashSet::new(); };
        thread.render_range().filter_map(|index| thread.row_msg(index))
            .filter(|message| matches!(&message.body, Body::Attachment(attachment) if attachment.ready && attachment.preview.is_some()))
            .filter(|message| !self.deleted.contains(&(conv.clone(), message.id)))
            .map(|message| (conv.clone(), message.id)).collect()
    }

    /// Fetch the previews of the visible conversation's image attachments not fetched yet.
    pub(super) fn fetch_previews(&mut self) -> Task<Msg> {
        let rendered = self.rendered_previews();
        self.files.previews.retain(|key, preview| !matches!(preview, Preview::Deferred) || rendered.contains(key));
        if !self.foreground || self.suspended || self.people.tab != Tab::Chat { return Task::none(); }
        let Some(conv) = self.selected.clone() else {
            return Task::none();
        };
        let in_flight = self
            .files
            .previews
            .values()
            .filter(|p| matches!(p, Preview::Loading))
            .count();
        // The rows laid out (on screen or about to be), newest first.
        let mut want: Vec<MsgId> = rendered
            .iter()
            .map(|(_, id)| *id)
            .filter(|id| !self.files.previews.contains_key(&(conv.clone(), *id)))
            .collect();
        want.sort_unstable_by(|a, b| b.cmp(a));
        want.truncate(PREVIEWS_IN_FLIGHT.saturating_sub(in_flight));
        let mut tasks = Vec::new();
        for id in want {
            self.files
                .previews
                .insert((conv.clone(), id), Preview::Loading);
            let c = conv.clone();
            tasks.push(self.spawn(
                self.backend.attachment_preview(conv.clone(), id),
                move |r| Data::Attach(AttachData::Preview(c, id, r)),
            ));
        }
        Task::batch(tasks)
    }

    fn attachment(&self, conv: &ConvId, id: MsgId) -> Option<&Attachment> {
        match &self.msg(conv, id)?.body {
            Body::Attachment(a) => Some(a),
            _ => None,
        }
    }

    fn start_download(
        &mut self,
        conv: ConvId,
        id: MsgId,
        dest: PathBuf,
        mode: SaveMode,
    ) -> Task<Msg> {
        self.download_to(conv, id, DownloadTarget { dest, mode, create_directory: false })
    }

    fn download_to(&mut self, conv: ConvId, id: MsgId, target: DownloadTarget) -> Task<Msg> {
        if matches!(
            self.files.downloads.get(&(conv.clone(), id)),
            Some(Download::Running { .. })
        ) {
            return Task::none();
        }
        let request = self.req();
        if target.create_directory {
            let directory = target.dest.parent().unwrap_or_else(|| Path::new("."));
            if let Err(error) = std::fs::create_dir_all(directory) {
                kbcore::log_warn!("creating the downloads folder failed: io: {:?}", error.kind());
                let error = format!("{}: {error}", directory.display());
                self.files.downloads.insert((conv, id), Download::Failed { request, target, error });
                return Task::none();
            }
        }
        let total = self.attachment(&conv, id).map_or(0, |a| a.size);
        let s = self.backend.download(conv.clone(), id, target.dest.clone(), target.mode);
        let c = conv.clone();
        let (task, handle) = self.spawn_stream(s, move |t| AttachData::Download(c.clone(), id, request, t));
        if let Some(handle) = handle {
            self.files.downloads.insert(
                (conv, id),
                Download::Running {
                    request,
                    target,
                    done: 0,
                    total,
                    handle: handle.abort_on_drop(),
                },
            );
        }
        task
    }

    fn choose_download_path(&mut self, conv: ConvId, id: MsgId, path: PathBuf) -> Task<Msg> {
        let directory = path.parent().map(Path::to_path_buf).unwrap_or_else(downloads_dir);
        let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let Some(context) = self.file_context_with_save_path(PickMode::Save(conv, id), Some(path)) else {
            return Task::none();
        };
        let task = pick_save(context, directory, name);
        self.watch_file_picker(task)
    }

    fn start_upload(&mut self, conv: ConvId, id: OutboxId) -> Task<Msg> {
        let Some(u) = self
            .files
            .uploads
            .get(&conv)
            .and_then(|v| v.iter().find(|u| u.id == id))
        else {
            return Task::none();
        };
        // A queued Retry click may outlive the failed row that rendered it. Keep the
        // existing transfer's handle so Cancel always aborts the only running upload.
        if u.handle.is_some() {
            return Task::none();
        }
        let checked = std::fs::metadata(&u.path).ok().filter(|metadata| metadata.is_file())
            .map(|metadata| FileVersion::from_metadata(&metadata));
        let Some(version) = u.version.filter(|version| Some(*version) == checked) else {
            if let Some(row) = self.files.uploads.get_mut(&conv).and_then(|rows| rows.iter_mut().find(|row| row.id == id)) {
                row.error = Some("The file changed on disk. Attach it again to review the new file before sending.".into());
            }
            return Task::none();
        };
        let s = self
            .backend
            .upload(conv.clone(), id, u.path.clone(), u.title.clone(), version);
        let recovery = self.checkpoint_unsent();
        let s: TransferStream<ChatMessage> = Box::pin(iced::futures::stream::once(async move {
            match recovery.await {
                Ok(()) => s,
                Err(error) => Box::pin(iced::futures::stream::once(async move { Transfer::Done(Err(error)) })) as TransferStream<ChatMessage>,
            }
        }).flatten());
        let c = conv.clone();
        let (task, handle) =
            self.spawn_stream(s, move |t| AttachData::Upload(c.clone(), id, Box::new(t)));
        if let Some(u) = self
            .files
            .uploads
            .get_mut(&conv)
            .and_then(|v| v.iter_mut().find(|u| u.id == id))
        {
            u.handle = handle;
            u.error = None;
        }
        task
    }

    /// An authenticated own message proves this upload was posted even if its direct
    /// response failed. Retire the local row and any remaining transfer/readback work.
    pub(super) fn acknowledge_upload(&mut self, conv: &ConvId, id: OutboxId) {
        let Some(uploads) = self.files.uploads.get_mut(conv) else { return; };
        let Some(index) = uploads.iter().position(|upload| upload.id == id) else { return; };
        let mut upload = uploads.remove(index);
        if let Some(handle) = upload.handle.take() { handle.abort(); }
    }

    /// Queue `files` for `conv`'s upload dialog (opening it).
    fn add_files(&mut self, conv: ConvId, paths: Vec<PathBuf>) -> Task<Msg> {
        if self.files.dialog.is_none() {
            let epoch = self.req();
            self.files.dialog = Some(Dialog::new(conv, epoch));
        }
        let d = self.files.dialog.as_mut().expect("created above");
        let mut tasks = vec![operation::focus(CAPTION_ID)];
        for p in paths {
            if let Ok(metadata) = std::fs::metadata(&p) && metadata.is_file() {
                let version = FileVersion::from_metadata(&metadata);
                d.source_revision += 1;
                let changed = d.versions.insert(p.clone(), version).is_some_and(|old| old != version);
                if changed { d.previews.remove(&p); }
                if d.files.iter().any(|(path, _)| path == &p) {
                    d.error = changed.then(|| "The file changed. Review the newly selected file before sending.".into());
                    continue;
                }
                d.files.push((p, String::new()));
                d.error = None;
            } else {
                d.error = Some(format!("Not a file: {}", p.display()));
            }
        }
        tasks.push(self.refresh_local_preview());
        Task::batch(tasks)
    }

    fn reselect_file(&mut self, context: &FileContext, paths: Vec<PathBuf>) -> Task<Msg> {
        let Some(row) = &context.reselect else { return Task::none(); };
        let Some(d) = self.files.dialog.as_mut() else { return Task::none(); };
        if paths.len() != 1 {
            d.error = Some("Choose exactly one file to replace this attachment.".into());
            return Task::none();
        }
        let path = paths.into_iter().next().unwrap();
        let Some(metadata) = std::fs::metadata(&path).ok().filter(|m| m.is_file()) else {
            d.error = Some("The selected file is unavailable. Choose it again.".into());
            return Task::none();
        };
        if d.files.iter().enumerate().any(|(index, (p, _))| index != row.index && *p == path) {
            d.error = Some("That file is already selected. Choose another file for this attachment.".into());
            return Task::none();
        }
        let Some((old, _)) = d.files.get_mut(row.index) else { return Task::none(); };
        let old = std::mem::replace(old, path.clone());
        d.previews.remove(&old);
        if !d.files.iter().any(|(p, _)| *p == old) { d.versions.remove(&old); }
        let version = FileVersion::from_metadata(&metadata);
        d.versions.insert(path.clone(), version);
        d.source_revision += 1;
        d.error = None;
        if let Some(parent) = path.parent() { self.files.last_dir = Some(parent.to_path_buf()); }
        Task::batch([self.refresh_local_preview(), operation::focus(CAPTION_ID)])
    }

    /// Only the current file needs a decoded preview. Dropping its abort-on-drop
    /// handle cancels queued decoder work when advancing or closing the dialog.
    fn refresh_local_preview(&mut self) -> Task<Msg> {
        let Some(d) = self.files.dialog.as_mut() else { return Task::none(); };
        let current = d.files.get(d.index).map(|(p, _)| p.clone());
        d.previews.retain(|p, _| Some(p) == current.as_ref());
        if current.as_ref().is_some_and(|p| d.previews.contains_key(p)) { return Task::none(); }
        if let Some(handle) = d.preview_handle.take() { handle.abort(); }
        let Some(path) = current.filter(|p| is_image(p)) else { return Task::none(); };
        let Some(version) = d.versions.get(&path).copied() else { return Task::none(); };
        d.previews.insert(path.clone(), None);
        let epoch = d.epoch;
        let (task, handle) = Task::perform(kbcore::attachments::decode_local_preview_versioned(path.clone(), version), move |r| {
            wrap(AttachMsg::LocalPreview(epoch, path.clone(), version, r.ok().map(|(width, height, rgba)| Image { width, height, rgba })))
        }).abortable();
        d.preview_handle = Some(handle.abort_on_drop());
        task
    }

    /// Stage an upload row without starting a stream or checkpointing a partial batch.
    fn queue_file(&mut self, d: &Dialog, i: usize) -> Option<OutboxId> {
        let (path, title) = d.files.get(i)?;
        let id = OutboxId::random();
        let version = d.versions.get(path).copied()?;
        let total = version.size();
        self.files
            .uploads
            .entry(d.conv.clone())
            .or_default()
            .push(Upload {
                id,
                path: path.clone(),
                title: title.trim().to_string(),
                done: 0,
                total,
                error: None,
                version: Some(version),
                handle: None,
            });
        Some(id)
    }

    /// Check every source in the exact set being confirmed before queuing any upload.
    fn upload_sources_current(&mut self) -> bool {
        let Some(conv) = self.files.dialog.as_ref().map(|dialog| dialog.conv.clone()) else { return false; };
        let error = if !self.can_compose_in(&conv) {
            Some("Conversation details must be available and allow sending before files can be sent.")
        } else if self.conversation_summary(&conv).and_then(ConvSummary::forced_lifetime).is_some() {
            Some("Messages here must explode, and sending exploding attachments is not supported yet.")
        } else { None };
        let Some(dialog) = &mut self.files.dialog else { return false; };
        if let Some(error) = error {
            dialog.error = Some(error.into());
            return false;
        }
        for (index, (path, _)) in dialog.files.iter().enumerate() {
            let current = std::fs::metadata(path).ok().filter(|metadata| metadata.is_file())
                .map(|metadata| FileVersion::from_metadata(&metadata));
            if current.is_none() || dialog.versions.get(path).copied() != current {
                dialog.index = index;
                dialog.error = Some("Nothing was sent: a selected file changed or is unavailable. Choose it again to review it before sending.".into());
                return false;
            }
        }
        true
    }

    fn send_dialog_files(&mut self) -> Task<Msg> {
        if self.files.dialog.as_ref().is_none_or(|d| d.files.is_empty()) { return Task::none(); }
        if !self.upload_sources_current() { return self.refresh_local_preview(); }
        let Some(dialog) = self.files.dialog.take() else { return Task::none(); };
        let conv = dialog.conv.clone();
        // Stage every row before admitting the first durable checkpoint, so a
        // lock cannot preserve only part of the confirmed batch.
        let uploads: Vec<_> = (0..dialog.files.len()).filter_map(|index| self.queue_file(&dialog, index)).collect();
        self.close_attachment_dialogs();
        // A transfer finishes posting before the next one starts.
        let task = uploads.into_iter().fold(Task::none(), |task, id| task.chain(self.start_upload(conv.clone(), id)));
        Task::batch([task, operation::focus(COMPOSER_ID)])
    }

    pub(super) fn on_attach(&mut self, m: AttachMsg) -> Task<Msg> {
        match m {
            AttachMsg::Dialog(context, m) => {
                let current = self.files.dialog.as_ref().is_some_and(|d| {
                    d.epoch == context.epoch && d.index == context.index
                        && (matches!(&*m, AttachMsg::Cancel)
                            || (d.source_revision == context.source_revision && self.selected.as_ref() == Some(&d.conv)))
                });
                if current && !self.secret_clip.closing && self.session.is_some() && matches!(self.screen, Screen::Main) {
                    return self.on_attach(*m);
                }
            }
            AttachMsg::Open => {
                let Some(conv) = self.selected.clone() else {
                    return Task::none();
                };
                if self.secret_clip.closing || self.session.is_none() || !matches!(self.screen, Screen::Main) {
                    return Task::none();
                }
                if self.files.dialog.is_none() {
                    let epoch = self.req();
                    self.files.dialog = Some(Dialog::new(conv, epoch));
                }
                let Some(context) = self.file_context(PickMode::Open) else { return Task::none() };
                let task = pick_files(context, self.files.last_dir.clone().unwrap_or_else(picker::home_dir));
                return self.watch_file_picker(task);
            }
            AttachMsg::Reselect => {
                let Some(row) = self.files.dialog.as_ref().filter(|d| d.files.get(d.index).is_some())
                    .map(|d| DialogContext { epoch: d.epoch, index: d.index, source_revision: d.source_revision }) else { return Task::none(); };
                let Some(mut context) = self.file_context(PickMode::Open) else { return Task::none(); };
                context.reselect = Some(row);
                self.files.picking = Some(context.clone());
                let task = pick_files(context, self.files.last_dir.clone().unwrap_or_else(picker::home_dir));
                return self.watch_file_picker(task);
            }
            AttachMsg::Browse => {
                let Some(context) = self.file_context(PickMode::Open) else { return Task::none() };
                let task = pick_files(context, self.files.last_dir.clone().unwrap_or_else(picker::home_dir));
                return self.watch_file_picker(task);
            }
            AttachMsg::ShowPicker(context) => return self.show_picker(context),
            AttachMsg::Picker(context, request, m) => return self.on_picker(context, request, m),
            AttachMsg::Picked(context, paths) => {
                if !self.current_file_context(&context) || context.mode != PickMode::Open {
                    return Task::none();
                }
                self.files.picking = None;
                self.native_picker_finished();
                if self.selected.as_ref() == Some(&context.conv) && !paths.is_empty() {
                    if context.reselect.is_some() { return self.reselect_file(&context, paths); }
                    let first_new = self.files.dialog.as_ref().map_or(0, |dialog| dialog.files.len());
                    let added = self.add_files(context.conv, paths);
                    if let Some(directory) = self.files.dialog.as_ref().and_then(|dialog| dialog.files.get(first_new))
                        .and_then(|(path, _)| path.parent()).filter(|path| !path.as_os_str().is_empty()) {
                        self.files.last_dir = Some(directory.to_path_buf());
                    }
                    return added;
                }
            }
            AttachMsg::Dropped(p) => {
                if self.secret_clip.closing || !matches!(self.screen, Screen::Main) || self.session.is_none() {
                    return Task::none();
                }
                let modal = self.modal_close_message();
                let upload_visible = matches!(&modal,
                    Some(Msg::Attach(AttachMsg::Dialog(_, close))) if matches!(&**close, AttachMsg::Cancel));
                if self.people.tab != Tab::Chat || modal.is_some() && !upload_visible {
                    return Task::none();
                }
                let Some(conv) = self
                    .files
                    .dialog
                    .as_ref()
                    .map(|d| d.conv.clone())
                    .or(self.selected.clone())
                else {
                    return Task::none();
                };
                return self.add_files(conv, vec![p]);
            }
            AttachMsg::Path(s) => {
                if let Some(d) = &mut self.files.dialog {
                    d.path = s;
                    d.error = None;
                }
            }
            AttachMsg::AddPath => {
                let Some(d) = &mut self.files.dialog else {
                    return Task::none();
                };
                let p = d.path.trim();
                if p.is_empty() {
                    return Task::none();
                }
                let p = match p.strip_prefix("~/") {
                    Some(rest) => dirs::home_dir()
                        .map(|h| h.join(rest))
                        .unwrap_or_else(|| PathBuf::from(p)),
                    None => PathBuf::from(p),
                };
                d.path.clear();
                let conv = d.conv.clone();
                return self.add_files(conv, vec![p]);
            }
            AttachMsg::Caption(s) => {
                if let Some(d) = &mut self.files.dialog
                    && let Some(f) = d.files.get_mut(d.index)
                {
                    f.1 = s;
                }
            }
            AttachMsg::Next => {
                let Some(d) = self.files.dialog.as_mut() else { return Task::none(); };
                if d.files.is_empty() {
                    return self.on_attach(AttachMsg::AddPath);
                }
                if d.index + 1 < d.files.len() {
                    d.index += 1;
                    d.error = None;
                    return Task::batch([self.refresh_local_preview(), operation::focus(CAPTION_ID)]);
                }
                return self.send_dialog_files();
            }
            AttachMsg::SendAll => {
                return self.send_dialog_files();
            }
            AttachMsg::Cancel => self.close_attachment_dialogs(),
            AttachMsg::Download(id) => {
                let Some(conv) = self.selected.clone() else {
                    return Task::none();
                };
                let Some(a) = self.attachment(&conv, id) else {
                    return Task::none();
                };
                let dir = downloads_dir();
                // Never overwrites: the backend reserves a free name atomically.
                let dest = dir.join(safe_filename(&a.filename));
                return self.download_to(conv, id, DownloadTarget { dest, mode: SaveMode::Unique, create_directory: true });
            }
            AttachMsg::RetryDownload(conv, id, request) => {
                if !self.conversation_current(&self.conversation_context(&conv)) || self.attachment(&conv, id).is_none() {
                    return Task::none();
                }
                let Some(Download::Failed { request: current, target, .. }) = self.files.downloads.get(&(conv.clone(), id)) else {
                    return Task::none();
                };
                if *current != request { return Task::none(); }
                let target = target.clone();
                // A failed attempt can outlive the overwrite decision. Ask again for
                // the same path instead of overwriting something that appeared since.
                if matches!(target.mode, SaveMode::Replace | SaveMode::ReplaceConfirmed(_)) {
                    return self.choose_download_path(conv, id, target.dest);
                }
                return self.download_to(conv, id, target);
            }
            AttachMsg::SaveAs(id) => {
                let Some(conv) = self.selected.clone() else {
                    return Task::none();
                };
                let Some(a) = self.attachment(&conv, id) else {
                    return Task::none();
                };
                let name = safe_filename(&a.filename);
                let dir = self.files.last_save_dir.clone().unwrap_or_else(downloads_dir);
                return self.choose_download_path(conv, id, dir.join(name));
            }
            // The user chose (and confirmed) this path in this exact save dialog.
            AttachMsg::SaveTo(context, dest, mode) => {
                if !self.current_file_context(&context) {
                    return Task::none();
                }
                self.files.picking = None;
                self.native_picker_finished();
                if self.selected.as_ref() == Some(&context.conv)
                    && let (PickMode::Save(conv, id), Some(dest)) = (context.mode, dest)
                {
                    self.files.last_save_dir = dest.parent().map(Path::to_path_buf);
                    return self.start_download(conv, id, dest, mode);
                }
            }
            AttachMsg::LocalPreview(epoch, p, version, img) => {
                if let Some(d) = self.files.dialog.as_mut().filter(|d| d.epoch == epoch && d.versions.get(&p) == Some(&version)
                    && d.files.get(d.index).is_some_and(|(path, _)| *path == p)) {
                    d.preview_handle = None;
                    match img {
                        Some(i) => {
                            if let Some(slot) = d.previews.get_mut(&p) {
                                *slot = Some(image::Handle::from_rgba(i.width, i.height, i.rgba));
                            }
                        }
                        // No preview: the file icon.
                        None => {
                            d.previews.remove(&p);
                        }
                    }
                }
            }
            AttachMsg::CancelDownload(conv, id, request) => {
                if !matches!(self.files.downloads.get(&(conv.clone(), id)),
                    Some(Download::Running { request: current, .. }) if *current == request) {
                    return Task::none();
                }
                if let Some(Download::Running { handle, .. }) =
                    self.files.downloads.remove(&(conv, id))
                {
                    // Dropping the transfer removes the partial file.
                    handle.abort();
                }
            }
            AttachMsg::DismissDownload(conv, id, request) => {
                if matches!(self.files.downloads.get(&(conv.clone(), id)),
                    Some(Download::Failed { request: current, .. }) if *current == request) {
                    self.files.downloads.remove(&(conv, id));
                }
            }
            // Downloaded files are never opened from here: they are untrusted.
            AttachMsg::ShowInFolder(p) => {
                return Task::perform(crate::launch::show_in_folder(p), |r| match r {
                    Ok(()) => Msg::Ignore,
                    Err(e) => Msg::Failed(format!("Couldn't show the file in its folder: {e}")),
                });
            }
            AttachMsg::CancelUpload(conv, id) => {
                if let Some(v) = self.files.uploads.get_mut(&conv) {
                    if let Some(h) = v
                        .iter()
                        .find(|u| u.id == id)
                        .and_then(|u| u.handle.as_ref())
                    {
                        h.abort();
                    }
                    v.retain(|u| u.id != id);
                }
            }
            AttachMsg::RetryUpload(conv, id) => return self.start_upload(conv, id),
        }
        Task::none()
    }

    /// Drop a message's decoded preview; a late decode is then ignored too.
    pub(super) fn drop_preview(&mut self, conv: &ConvId, id: MsgId) {
        if let Some(Preview::Ready(_, w, h)) = self.files.previews.remove(&(conv.clone(), id)) {
            let freed = u64::from(w) * u64::from(h) * 4;
            self.files.preview_bytes = self.files.preview_bytes.saturating_sub(freed);
        }
    }

    pub(super) fn on_attach_data(&mut self, d: AttachData) -> Task<Msg> {
        match d {
            AttachData::Preview(conv, id, r) => {
                let key = (conv, id);
                if !matches!(self.files.previews.get(&key), Some(Preview::Loading)) {
                    return Task::none();
                }
                let p = match r {
                    Ok(img) => {
                        let bytes = img.rgba.len() as u64;
                        let rendered = self.rendered_previews();
                        // A request can finish after navigation. Do not evict visible
                        // images to admit a result that is no longer being rendered.
                        if self.files.preview_bytes + bytes > MAX_PREVIEW_BYTES && !rendered.contains(&key) {
                            self.files.previews.remove(&key);
                            return Task::none();
                        }
                        if self.make_room(bytes, &rendered) {
                            self.files.preview_bytes += bytes;
                            Preview::Ready(
                                image::Handle::from_rgba(img.width, img.height, img.rgba),
                                img.width,
                                img.height,
                            )
                        } else {
                            Preview::Deferred
                        }
                    }
                    Err(_) => Preview::Failed,
                };
                self.files.previews.insert(key, p);
            }
            AttachData::Download(conv, id, request, t) => {
                let key = (conv, id);
                let Some(Download::Running { request: current, target, done, total, .. }) =
                    self.files.downloads.get_mut(&key)
                else {
                    return Task::none();
                };
                if *current != request { return Task::none(); }
                match t {
                    Transfer::Progress(d, t) => (*done, *total) = (d, t),
                    Transfer::Done(Ok(path)) => {
                        self.files.downloads.insert(key, Download::Saved(path));
                    }
                    Transfer::Done(Err(e)) => {
                        let target = target.clone();
                        self.files.downloads.insert(key, Download::Failed { request, target, error: e.0 });
                    }
                }
            }
            AttachData::Upload(conv, id, t) => {
                let Some(u) = self
                    .files
                    .uploads
                    .get_mut(&conv)
                    .and_then(|v| v.iter_mut().find(|u| u.id == id))
                else {
                    return Task::none();
                };
                match *t {
                    Transfer::Progress(d, t) => (u.done, u.total) = (d, t),
                    Transfer::Done(Err(e)) => {
                        u.error = Some(e.0);
                        u.handle = None;
                    }
                    Transfer::Done(Ok(m)) => {
                        if let Some(v) = self.files.uploads.get_mut(&conv) {
                            v.retain(|u| u.id != id);
                        }
                        if let Some(c) = self.conv_mut(&conv) {
                            if let Body::Attachment(a) = &m.body {
                                c.snippet = format!(
                                    "[attachment: {}]",
                                    if a.title.is_empty() {
                                        &a.filename
                                    } else {
                                        &a.title
                                    }
                                );
                            }
                            c.last_ts = c.last_ts.max(m.ts);
                        }
                        let (settled, scroll) = self.settle_sent_message(&conv, m);
                        let bottom = if scroll && self.people.tab == Tab::Chat && self.selected.as_ref() == Some(&conv) {
                            to_bottom(&conv)
                        } else { Task::none() };
                        return Task::batch([settled, bottom]);
                    }
                }
            }
        }
        Task::none()
    }

    /// Free decoded previews outside the currently rendered rows, including older images
    /// of the same chat. A cache full of offscreen images must not starve visible ones.
    fn make_room(&mut self, bytes: u64, rendered: &HashSet<(ConvId, MsgId)>) -> bool {
        if self.files.preview_bytes + bytes <= MAX_PREVIEW_BYTES {
            return true;
        }
        let evict: Vec<(ConvId, MsgId)> = self
            .files
            .previews
            .iter()
            .filter(|(key, preview)| !rendered.contains(*key) && matches!(preview, Preview::Ready(..)))
            .map(|(k, _)| k.clone())
            .collect();
        for k in evict {
            if let Some(Preview::Ready(_, w, h)) = self.files.previews.remove(&k) {
                let freed = u64::from(w) * u64::from(h) * 4;
                self.files.preview_bytes = self.files.preview_bytes.saturating_sub(freed);
            }
            if self.files.preview_bytes + bytes <= MAX_PREVIEW_BYTES {
                return true;
            }
        }
        false
    }

    /// Drop everything of the attachment UI (on lock): decrypted previews included.
    pub(super) fn clear_files(&mut self) {
        self.native_picker_finished();
        self.files = Files::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filenames_from_messages_are_made_safe() {
        assert_eq!(safe_filename("../../.bashrc"), "bashrc");
        assert_eq!(safe_filename("a/b\\c.txt"), "c.txt");
        assert_eq!(safe_filename(""), "attachment");
        assert_eq!(safe_filename(".."), "attachment");
        assert_eq!(safe_filename("x\u{7}y.png"), "xy.png");
        assert_eq!(safe_filename("photo.jpg"), "photo.jpg");
        assert_eq!(safe_filename("C:evil.txt"), "C_evil.txt");
        assert_eq!(safe_filename("C:\\Windows\\x.dll"), "x.dll");
        assert_eq!(safe_filename("file.txt:stream"), "file.txt_stream");
        assert_eq!(safe_filename("nul.txt"), "_nul.txt");
        assert_eq!(safe_filename("COM1"), "_COM1");
        assert_eq!(safe_filename("a?b*.png "), "a_b_.png");
    }

    #[test]
    fn oversized_remote_download_names_fit_a_filesystem_component() {
        for (remote, extension) in [
            (format!("{}.pdf", "a".repeat(300)), Some("pdf")),
            (format!("{}.png", "é".repeat(200)), Some("png")),
            (format!("x.{}", "界".repeat(100)), None),
            (format!("CONsuffix.{}", "a".repeat(251)), None),
        ] {
            let name = safe_filename(&remote);
            assert!(name.len() <= 255, "the remote basename must fit: {} bytes", name.len());
            assert!(!name.starts_with('.'));
            if let Some(extension) = extension { assert_eq!(Path::new(&name).extension().unwrap(), extension); }
            let stem = name.split('.').next().unwrap().to_ascii_uppercase();
            assert!(!matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL"));
        }
        assert_eq!(safe_filename("photo.jpg"), "photo.jpg");
        assert_eq!(safe_filename(&format!("{}.txt", "a".repeat(251))).len(), 255);
    }

    fn app(account: &str, conv: &str) -> App {
        recorded_app(account, conv).0
    }

    fn recorded_app(account: &str, conv: &str) -> (App, std::sync::Arc<crate::mock::MockBackend>) {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        let _ = a.enter_main(Account { username: account.into() });
        a.selected = Some(ConvId(conv.into()));
        a.inbox.data = Some(vec![crate::app::tests::summary(&ConvId(conv.into()))]);
        (a, backend)
    }

    fn image_thread(a: &mut App, conv: &ConvId, count: MsgId) {
        let mut thread = Thread::default();
        thread.view_w = 600.0;
        thread.view_h = 720.0;
        thread.msgs.data = Some((1..=count).map(|id| ChatMessage {
            id, sender: "alice".into(), sender_device: String::new(), outbox_id: None, ts: 1,
            body: Body::Attachment(Attachment { filename: "photo.png".into(), title: String::new(), size: 10,
                mime_type: "image/png".into(), dims: Some((640, 640)), preview: Some(Some((640, 640))), ready: true }),
            edited: false, verification: Verification::Verified, reactions: vec![], reply_to: None,
            explode: None, sender_is_bot: false, bot: None,
        }).collect());
        thread.sync_rows("me");
        a.threads.insert(conv.clone(), thread);
    }

    /// Exercise realistic cache accounting without allocating hundreds of MiB in tests.
    fn cached_image(a: &mut App, conv: &ConvId, id: MsgId, side: u32) {
        a.files.previews.insert((conv.clone(), id), Preview::Ready(
            image::Handle::from_rgba(1, 1, vec![0; 4]), side, side,
        ));
        a.files.preview_bytes += u64::from(side) * u64::from(side) * 4;
    }

    fn decoded_image(side: u32) -> Image {
        Image { width: side, height: side, rgba: vec![0; (side as usize).pow(2) * 4] }
    }

    #[test]
    fn offscreen_previews_of_the_same_chat_make_room_for_visible_images() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 123);
        for id in 1..123 { cached_image(&mut a, &conv, id, 640); }
        let rendered = a.rendered_previews();
        assert!(rendered.contains(&(conv.clone(), 123)));
        assert!(!rendered.contains(&(conv.clone(), 1)));
        a.files.previews.insert((conv.clone(), 123), Preview::Loading);

        drop(a.on_attach_data(AttachData::Preview(conv.clone(), 123, Ok(decoded_image(640)))));

        assert!(matches!(a.files.previews.get(&(conv, 123)), Some(Preview::Ready(..))));
        assert!(a.files.preview_bytes <= MAX_PREVIEW_BYTES);
        for key in rendered {
            assert!(matches!(a.files.previews.get(&key), Some(Preview::Ready(..))),
                "admitting a new preview must preserve images still being rendered");
        }
    }

    #[test]
    fn late_offscreen_previews_do_not_evict_the_visible_chat_or_restart_on_other_tabs() {
        for tab in [Tab::Chat, Tab::Devices] {
            let mut a = app("me", "old-chat");
            let old = ConvId("old-chat".into());
            let current = ConvId("current-chat".into());
            image_thread(&mut a, &old, 1);
            image_thread(&mut a, &current, 1);
            // Three decoded 4096x4096 images exactly fill the cache budget. Only
            // the first belongs to the currently rendered chat.
            for id in 1..=3 { cached_image(&mut a, &current, id, 4096); }
            assert_eq!(a.files.preview_bytes, MAX_PREVIEW_BYTES);
            a.files.previews.insert((old.clone(), 1), Preview::Loading);
            a.selected = Some(current.clone());
            a.people.tab = tab;

            drop(a.on_attach_data(AttachData::Preview(old.clone(), 1, Ok(decoded_image(1)))));

            assert!(!a.files.previews.contains_key(&(old.clone(), 1)));
            assert_eq!(a.files.preview_bytes, MAX_PREVIEW_BYTES);
            assert!(matches!(a.files.previews.get(&(current, 1)), Some(Preview::Ready(..))));
            a.selected = Some(old.clone());
            if tab != Tab::Chat {
                assert_eq!(a.fetch_previews().units(), 0);
                assert!(!a.files.previews.contains_key(&(old.clone(), 1)));
                a.people.tab = Tab::Chat;
            }
            assert_eq!(a.fetch_previews().units(), 1);
            assert!(matches!(a.files.previews.get(&(old, 1)), Some(Preview::Loading)));
        }
    }

    #[test]
    fn exhausted_visible_preview_budget_defers_without_a_fetch_loop() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 4);
        for id in 1..=3 { cached_image(&mut a, &conv, id, 4096); }
        assert_eq!(a.rendered_previews().len(), 4);
        a.files.previews.insert((conv.clone(), 4), Preview::Loading);
        drop(a.on_attach_data(AttachData::Preview(conv.clone(), 4, Ok(decoded_image(1)))));
        assert!(matches!(a.files.previews.get(&(conv.clone(), 4)), Some(Preview::Deferred)));
        for _ in 0..3 {
            assert_eq!(a.fetch_previews().units(), 0);
            assert!(matches!(a.files.previews.get(&(conv.clone(), 4)), Some(Preview::Deferred)));
        }

        a.people.tab = Tab::Devices;
        assert_eq!(a.fetch_previews().units(), 0);
        assert!(!a.files.previews.contains_key(&(conv.clone(), 4)));
        a.people.tab = Tab::Chat;
        assert_eq!(a.fetch_previews().units(), 1);
        assert!(matches!(a.files.previews.get(&(conv, 4)), Some(Preview::Loading)));
    }

    #[test]
    fn deleted_attachments_release_loading_and_ready_previews_even_from_stale_pages() {
        for ready in [false, true] {
            for route in 0..3 {
                let mut a = app("me", "chat");
                let conv = ConvId("chat".into());
                image_thread(&mut a, &conv, 1);
                let old = a.threads[&conv].msgs.data.as_ref().unwrap()[0].clone();
                let mut deleted = old.clone();
                deleted.body = Body::Deleted;
                if ready {
                    cached_image(&mut a, &conv, 1, 1);
                } else {
                    a.files.previews.insert((conv.clone(), 1), Preview::Loading);
                }
                let data = if route == 0 {
                    Data::Changed(conv.clone(), Ok(vec![deleted]))
                } else {
                    let request = 20;
                    a.threads.get_mut(&conv).unwrap().msgs.start(request);
                    Data::Thread(conv.clone(), if route == 1 { request } else { request - 1 }, Ok((vec![deleted], None)))
                };

                drop(a.on_data(data));

                assert!(a.deleted.contains(&(conv.clone(), 1)));
                assert!(!a.files.previews.contains_key(&(conv.clone(), 1)));
                assert_eq!(a.files.preview_bytes, 0);
                drop(a.on_attach_data(AttachData::Preview(conv.clone(), 1, Ok(decoded_image(1)))));
                assert!(!a.files.previews.contains_key(&(conv.clone(), 1)), "late decode cannot revive a deleted preview");
                a.threads.get_mut(&conv).unwrap().sync_rows("me");
                assert_eq!(a.fetch_previews().units(), 0, "a stale page must not restart the deleted attachment's preview");

                // A cached copy predating the delete cannot resurrect the attachment.
                drop(a.on_data(Data::Changed(conv.clone(), Ok(vec![old]))));
                assert!(matches!(a.threads[&conv].msgs.data.as_ref().unwrap()[0].body, Body::Deleted));
            }
        }
    }

    #[test]
    fn ending_a_session_forgets_its_deletion_tombstones() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 1);
        let mut deleted = a.threads[&conv].msgs.data.as_ref().unwrap()[0].clone();
        deleted.body = Body::Deleted;
        drop(a.on_data(Data::Changed(conv.clone(), Ok(vec![deleted]))));
        assert!(a.deleted.contains(&(conv.clone(), 1)));

        a.end_session();

        assert!(a.deleted.is_empty());
        drop(a.enter_main(Account { username: "another-account".into() }));
        a.selected = Some(conv.clone());
        image_thread(&mut a, &conv, 1);
        assert_eq!(a.fetch_previews().units(), 1);
        assert!(matches!(a.files.previews.get(&(conv, 1)), Some(Preview::Loading)));
    }

    #[test]
    fn hidden_account_attachment_previews_wait_until_the_account_is_selected() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let mut thread = Thread::default();
        thread.view_w = 600.0;
        thread.view_h = 720.0;
        thread.msgs.data = Some(vec![ChatMessage {
            id: 5, sender: "alice".into(), sender_device: String::new(), outbox_id: None, ts: 1,
            body: Body::Attachment(Attachment { filename: "photo.png".into(), title: String::new(), size: 10,
                mime_type: "image/png".into(), dims: Some((1,1)), preview: Some(Some((1,1))), ready: true }),
            edited: false, verification: Verification::Verified, reactions: vec![], reply_to: None,
            explode: None, sender_is_bot: false, bot: None,
        }]);
        thread.sync_rows("me");
        a.threads.insert(conv.clone(), thread);
        a.foreground = false;
        assert_eq!(a.fetch_previews().units(), 0);
        assert!(a.files.previews.is_empty());
        drop(a.set_foreground(true, false));
        assert!(matches!(a.files.previews.get(&(conv,5)), Some(Preview::Loading)));
    }

    fn open(a: &mut App) -> FileContext {
        let _ = a.on_attach(AttachMsg::Open);
        a.files.picking.clone().unwrap()
    }

    struct TempFile(PathBuf);
    impl TempFile {
        fn new() -> Self {
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).unwrap();
            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("rustkeybase-picker-{suffix}.txt"));
            std::fs::write(&path, "synthetic private file").unwrap();
            Self(path)
        }
    }
    impl Drop for TempFile {
        fn drop(&mut self) { let _ = std::fs::remove_file(&self.0); }
    }

    #[test]
    fn window_file_drops_belong_to_the_visible_chat_or_upload_dialog() {
        let file = TempFile::new();
        let mut app = app("me", "chat");
        let drop_file = |app: &mut App| {
            drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::Attach(AttachMsg::Dropped(file.0.clone()))))));
        };
        app.about = true;
        drop_file(&mut app);
        assert!(app.files.dialog.is_none());
        app.about = false;
        for tab in [Tab::Devices, Tab::Settings, Tab::Scheduled] {
            app.people.tab = tab;
            drop_file(&mut app);
            assert!(app.files.dialog.is_none());
        }
        app.people.tab = Tab::Chat;
        drop(app.on_people(PeopleMsg::OpenProfile("bob".into())));
        drop_file(&mut app);
        assert!(app.files.dialog.is_none());
        drop(app.on_people(PeopleMsg::CloseProfile));
        drop_file(&mut app);
        let dialog = app.files.dialog.as_ref().unwrap();
        let epoch = dialog.epoch;
        assert_eq!(dialog.files, [(file.0.clone(), String::new())]);
        drop_file(&mut app);
        assert_eq!(app.files.dialog.as_ref().unwrap().files.len(), 1, "dropping the same selected path does not duplicate it");
        let second = TempFile::new();
        drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::Attach(AttachMsg::Dropped(second.0.clone()))))));
        assert_eq!(app.files.dialog.as_ref().unwrap().files.len(), 2, "another dropped file joins the visible upload");
        let unseen = TempFile::new();
        // An existing upload behind a profile does not make that upload visible.
        drop(app.on_people(PeopleMsg::OpenProfile("bob".into())));
        drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::Attach(AttachMsg::Dropped(unseen.0.clone()))))));
        assert_eq!(app.files.dialog.as_ref().unwrap().epoch, epoch);
        assert_eq!(app.files.dialog.as_ref().unwrap().files.len(), 2);
        drop(app.on_people(PeopleMsg::CloseProfile));
        let context = app.file_context(PickMode::Open).unwrap();
        app.files.last_dir = Some(std::env::temp_dir());
        drop(app.show_picker(context));
        assert!(app.files.picker.is_some());
        drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::Attach(AttachMsg::Dropped(unseen.0.clone()))))));
        assert!(app.files.picker.is_some());
        assert_eq!(app.files.dialog.as_ref().unwrap().files.len(), 2, "the file browser owns its selection");
    }

    #[test]
    fn repeated_retry_keeps_one_upload_that_cancel_can_abort() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let file = TempFile::new();
        let id = OutboxId([7; 16]);
        a.files.uploads.insert(conv.clone(), vec![Upload {
            id, path: file.0.clone(), title: String::new(), done: 0, total: 0,
            error: Some("synthetic upload failure".into()), handle: None,
            version: Some(FileVersion::from_metadata(&std::fs::metadata(&file.0).unwrap())),
        }]);
        let retry = a.on_attach(AttachMsg::RetryUpload(conv.clone(), id));
        assert!(retry.units() > 0);
        let handle = a.files.uploads[&conv][0].handle.as_ref().unwrap().clone();
        assert_eq!(a.on_attach(AttachMsg::RetryUpload(conv.clone(), id)).units(), 0);
        assert!(!handle.is_aborted());
        drop(a.on_attach(AttachMsg::CancelUpload(conv.clone(), id)));
        assert!(handle.is_aborted(), "Cancel must still own the first retry's handle");
        assert!(a.files.uploads[&conv].is_empty());
        drop(retry); // No transfer was polled or posted.
    }

    #[test]
    fn upload_dialog_selection_and_captions_survive_account_and_conversation_switches() {
        let mut a = app("me", "chat");
        let chat = ConvId("chat".into());
        let other = ConvId("other".into());
        let file = TempFile::new();
        let second = TempFile::new();
        drop(a.add_files(chat.clone(), vec![file.0.clone(), second.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("first account caption".into())));
        let stale_send = a.files.dialog.as_ref().unwrap().message(AttachMsg::SendAll);
        drop(a.on_attach(AttachMsg::Browse));
        let stale_picker = a.files.picking.clone().unwrap();
        drop(a.set_foreground(false, false));
        assert!(a.files.dialog.is_none() && a.files.picking.is_none());
        drop(a.set_foreground(true, false));
        let dialog = a.files.dialog.as_ref().expect("switching accounts must preserve unfinished attachments");
        assert_eq!(dialog.conv, chat);
        assert_eq!(dialog.files, vec![(file.0.clone(), "first account caption".into()), (second.0.clone(), String::new())]);
        drop(a.update(stale_send));
        drop(a.on_attach(AttachMsg::Picked(stale_picker, vec![file.0.clone()])));
        assert!(a.files.uploads.is_empty(), "pre-switch send and chooser callbacks are retired");
        assert_eq!(a.files.dialog.as_ref().unwrap().files.len(), 2);
        drop(a.update(Msg::Select(other.clone())));
        assert!(a.files.dialog.is_none());
        drop(a.add_files(other.clone(), vec![second.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("other conversation caption".into())));
        drop(a.update(Msg::Select(chat.clone())));
        assert_eq!(a.files.dialog.as_ref().unwrap().files[0].1, "first account caption");
        drop(a.update(Msg::Select(other.clone())));
        assert_eq!(a.files.dialog.as_ref().unwrap().files[0].1, "other conversation caption");
        drop(a.on_attach(AttachMsg::Cancel));
        drop(a.set_foreground(false, false));
        drop(a.set_foreground(true, false));
        assert!(a.files.dialog.is_none(), "explicit Cancel still discards that dialog");
        drop(a.update(Msg::Select(chat)));
        assert!(a.files.dialog.is_some());
        drop(a.update(Msg::Lock));
        drop(a.enter_main(Account { username: "me".into() }));
        drop(a.update(Msg::Select(ConvId("chat".into()))));
        let restored = a.files.dialog.as_ref().expect("unlock restores the saved selection without posting it");
        assert_eq!(restored.files, vec![(file.0.clone(), "first account caption".into()), (second.0.clone(), String::new())]);
        assert!(a.files.uploads.is_empty());
    }

    #[test]
    fn reviewing_files_preserves_all_captions_across_switches_and_cancel_sends_nothing() {
        let mut a = app("me", "chat");
        let chat = ConvId("chat".into());
        let first = TempFile::new();
        let second = TempFile::new();
        drop(a.add_files(chat.clone(), vec![first.0.clone(), second.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("first staged caption".into())));
        let next = a.files.dialog.as_ref().unwrap().message(AttachMsg::Next);
        drop(a.update(next)); // Both the button and caption Enter use this message.
        assert!(a.files.uploads.is_empty(), "Next must never queue an upload");
        drop(a.on_attach(AttachMsg::Caption("unfinished caption".into())));
        drop(a.set_foreground(false, false));
        let draft = &a.files.drafts[&chat];
        let expected = vec![(first.0.clone(), "first staged caption".into()), (second.0.clone(), "unfinished caption".into())];
        assert_eq!(draft.files, expected);
        assert_eq!(draft.index, 1);
        assert!(draft.versions.contains_key(&first.0));
        assert!(draft.versions.contains_key(&second.0));
        drop(a.set_foreground(true, false));
        assert_eq!(a.files.dialog.as_ref().unwrap().files, expected);
        assert_eq!(a.files.dialog.as_ref().unwrap().index, 1);
        let cancel = a.files.dialog.as_ref().unwrap().message(AttachMsg::Cancel);
        drop(a.update(cancel));
        assert!(a.files.dialog.is_none());
        assert!(a.files.uploads.is_empty(), "Cancel after Next must send nothing");
    }

    #[tokio::test]
    async fn final_send_posts_every_staged_file_in_order_with_its_own_caption() {
        let (mut a, backend) = recorded_app("me", "c1");
        backend.login("me".into(), Secret::new("synthetic ".repeat(12)), None).await.unwrap();
        let conv = ConvId("c1".into());
        let first = TempFile::new();
        let second = TempFile::new();
        drop(a.add_files(conv.clone(), vec![first.0.clone(), second.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("first caption".into())));
        let next = a.files.dialog.as_ref().unwrap().message(AttachMsg::Next);
        drop(a.update(next));
        assert!(a.files.uploads.is_empty());
        drop(a.on_attach(AttachMsg::Caption("second caption".into())));
        let send = a.files.dialog.as_ref().unwrap().message(AttachMsg::Next);
        let task = a.update(send);
        assert!(a.files.dialog.is_none());
        let uploads = &a.files.uploads[&conv];
        let (first_id, second_id) = (uploads[0].id, uploads[1].id);
        assert_eq!(uploads.iter().map(|u| (&u.path, u.title.as_str())).collect::<Vec<_>>(),
            vec![(&first.0, "first caption"), (&second.0, "second caption")]);
        let mut completed = Vec::new();
        let mut actions = iced_runtime::task::into_stream(task).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while let Some(action) = actions.next().await {
                if let iced_runtime::Action::Output(message) = action {
                    if let Msg::Data(_, data) = &message
                        && let Data::Attach(AttachData::Upload(target, id, result)) = &**data {
                        assert_eq!(target, &conv, "the confirmed dialog binds every upload destination");
                        if *id == second_id {
                            assert_eq!(completed.first().map(|(id, _)| *id), Some(first_id),
                                "the second transfer must not start before the first posts");
                        }
                        if let Transfer::Done(result) = &**result {
                            let message = result.as_ref().expect("synthetic upload succeeds");
                            let Body::Attachment(file) = &message.body else { panic!("attachment result") };
                            completed.push((*id, file.title.clone()));
                        }
                    }
                    drop(a.update(message));
                }
            }
        }).await.expect("the two mock uploads must finish");
        assert_eq!(completed, vec![(first_id, "first caption".into()), (second_id, "second caption".into())]);
        assert!(a.files.uploads[&conv].is_empty());
    }

    #[test]
    fn final_send_rechecks_earlier_sources_without_sending_or_dropping_other_files() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let first = TempFile::new();
        let second = TempFile::new();
        drop(a.add_files(conv.clone(), vec![first.0.clone(), second.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("first caption".into())));
        drop(a.on_attach(AttachMsg::Next));
        drop(a.on_attach(AttachMsg::Caption("second caption".into())));
        std::fs::write(&first.0, b"changed after its caption was reviewed").unwrap();
        drop(a.on_attach(AttachMsg::Next));
        assert!(a.files.uploads.is_empty(), "all source checks precede any upload");
        let dialog = a.files.dialog.as_ref().expect("preserve the entire selection on failure");
        assert_eq!(dialog.files, vec![(first.0.clone(), "first caption".into()), (second.0.clone(), "second caption".into())]);
        assert_eq!(dialog.index, 0, "Choose file again must repair the failing source");
        assert!(dialog.error.as_deref().unwrap().starts_with("Nothing was sent:"));
        let replacement = TempFile::new();
        drop(a.on_attach(AttachMsg::Reselect));
        let context = a.files.picking.clone().unwrap();
        drop(a.on_attach(AttachMsg::Picked(context, vec![replacement.0.clone()])));
        assert_eq!(a.files.dialog.as_ref().unwrap().files[0], (replacement.0.clone(), "first caption".into()));
        assert!(a.files.uploads.is_empty());
    }

    #[test]
    fn send_all_from_the_middle_queues_every_staged_file_in_order() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let first = TempFile::new();
        let second = TempFile::new();
        let third = TempFile::new();
        drop(a.add_files(conv.clone(), vec![first.0.clone(), second.0.clone(), third.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("first caption".into())));
        let stale_caption = a.files.dialog.as_ref().unwrap().message(AttachMsg::Caption("stale first caption".into()));
        drop(a.on_attach(AttachMsg::Next));
        drop(a.on_attach(AttachMsg::Caption("second caption".into())));
        drop(a.on_attach(AttachMsg::SendAll)); // No transfer is polled in this state test.
        assert_eq!(a.files.uploads[&conv].iter().map(|u| (&u.path, u.title.as_str())).collect::<Vec<_>>(),
            vec![(&first.0, "first caption"), (&second.0, "second caption"), (&third.0, "")]);
        assert!(a.files.dialog.is_none(), "Send all confirms every staged row");
        drop(a.update(stale_caption));
        assert_eq!(a.files.uploads[&conv][0].title, "first caption");
        drop(a.on_attach(AttachMsg::Cancel));
        assert_eq!(a.files.uploads[&conv].len(), 3);
    }

    #[test]
    fn send_all_from_the_middle_rechecks_earlier_sources_before_any_upload() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let files = [TempFile::new(), TempFile::new(), TempFile::new()];
        drop(a.add_files(conv, files.iter().map(|f| f.0.clone()).collect()));
        drop(a.on_attach(AttachMsg::Caption("first caption".into())));
        drop(a.on_attach(AttachMsg::Next));
        drop(a.on_attach(AttachMsg::Caption("second caption".into())));
        std::fs::write(&files[0].0, b"changed while reviewing file two").unwrap();
        let send = a.files.dialog.as_ref().unwrap().message(AttachMsg::SendAll);
        drop(a.update(send));
        assert!(a.files.uploads.is_empty());
        let dialog = a.files.dialog.as_ref().unwrap();
        assert_eq!(dialog.files.len(), 3);
        assert_eq!(dialog.index, 0);
        assert_eq!(dialog.files[0].1, "first caption");
        assert_eq!(dialog.files[1].1, "second caption");
        assert!(dialog.error.as_deref().unwrap().starts_with("Nothing was sent:"));
    }

    #[test]
    fn suspended_upload_dialogs_drop_previews_and_cannot_survive_leaving_the_chat() {
        let mut a = app("me", "chat");
        let chat = ConvId("chat".into());
        let source = TempFile::new();
        let image = TempFile(source.0.with_extension("png"));
        std::fs::write(&image.0, b"synthetic unpolled image").unwrap();
        let preview = a.add_files(chat.clone(), vec![image.0.clone()]);
        let dialog = a.files.dialog.as_ref().unwrap();
        let previous_epoch = dialog.epoch;
        let stale_cancel = dialog.message(AttachMsg::Cancel);
        let version = dialog.versions[&image.0];
        let handle = dialog.preview_handle.as_ref().unwrap().clone();
        drop(a.set_foreground(false, false));
        assert!(handle.is_aborted());
        assert!(a.files.drafts[&chat].previews.is_empty());
        drop(a.set_foreground(true, false));
        assert_ne!(a.files.dialog.as_ref().unwrap().epoch, previous_epoch);
        drop(a.update(stale_cancel));
        drop(a.on_attach(AttachMsg::LocalPreview(previous_epoch, image.0.clone(), version,
            Some(Image { width: 1, height: 1, rgba: vec![0; 4] }))));
        assert!(a.files.dialog.as_ref().unwrap().previews[&image.0].is_none());
        drop(a.set_foreground(false, false));
        a.close_left_chats(|id| id == &chat);
        assert!(!a.files.drafts.contains_key(&chat));
        a.selected = Some(chat);
        drop(a.set_foreground(true, false));
        assert!(a.files.dialog.is_none());
        drop(preview); // Neither the old decoder nor any upload was polled.
    }

    #[test]
    fn pending_metadata_preserves_attachments_when_sending_is_not_allowed() {
        for state in ["missing", "error", "reset", "finalized", "forced", "allowed"] {
            for all in [false, true] {
                let mut a = app("me", "chat");
                let conv = ConvId("chat".into());
                let mut summary = a.inbox.data.take().unwrap().pop().unwrap();
                match state {
                    "error" => summary.error = Some("synthetic verification failure".into()),
                    "reset" => summary.reset = vec!["alice".into()],
                    "finalized" => summary.finalized_by = Some("alice".into()),
                    "forced" => summary.retention.conv = Some(kbcore::chat::retention::Policy::Ephemeral(30)),
                    _ => {},
                }
                if state != "missing" { a.apply_summary(summary); }
                assert!(a.inbox.loading() && a.inbox.data.is_none());
                let file = TempFile::new();
                drop(a.add_files(conv.clone(), vec![file.0.clone()]));
                drop(a.on_attach(AttachMsg::Caption("keep this attachment caption".into())));
                let submit = a.files.dialog.as_ref().unwrap().message(if all { AttachMsg::SendAll } else { AttachMsg::Next });
                drop(a.update(submit));
                if state == "allowed" {
                    assert_eq!(a.files.uploads[&conv][0].title, "keep this attachment caption");
                } else {
                    assert!(a.files.uploads.is_empty(), "{state}");
                    let dialog = a.files.dialog.as_ref().expect("blocked sends must keep the selection");
                    assert_eq!(dialog.files, vec![(file.0.clone(), "keep this attachment caption".into())]);
                    assert!(dialog.error.is_some(), "{state}");
                }
            }
        }
    }

    #[test]
    fn resumed_upload_dialog_revalidates_the_original_versions_before_sending() {
        let mut a = app("me", "chat");
        let chat = ConvId("chat".into());
        let file = TempFile::new();
        drop(a.add_files(chat.clone(), vec![file.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("do not lose this caption".into())));
        drop(a.set_foreground(false, false));
        std::fs::write(&file.0, b"a different source replaced the selected file while away").unwrap();
        drop(a.set_foreground(true, false));
        let dialog = a.files.dialog.as_ref().expect("retain the selection for review");
        assert_eq!(dialog.files[0].1, "do not lose this caption");
        assert!(dialog.error.is_some(), "a changed file is flagged immediately on resume");
        drop(a.on_attach(AttachMsg::SendAll));
        assert!(a.files.uploads.is_empty(), "resuming cannot accept a new version silently");
        drop(a.add_files(chat.clone(), vec![file.0.clone()]));
        drop(a.on_attach(AttachMsg::SendAll));
        assert_eq!(a.files.uploads[&chat][0].title, "do not lose this caption");
    }

    #[test]
    fn changed_attachment_sources_require_reconfirmation_without_losing_captions() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let file = TempFile::new();
        drop(a.add_files(conv.clone(), vec![file.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("caption kept for review".into())));
        let old_send = a.files.dialog.as_ref().unwrap().message(AttachMsg::Next);
        std::fs::write(&file.0, b"a different source replaced the selected file").unwrap();
        drop(a.on_attach(AttachMsg::Next));
        assert!(a.files.uploads.get(&conv).is_none_or(Vec::is_empty), "a changed file must not start uploading");
        let dialog = a.files.dialog.as_ref().expect("keep the dialog for reconfirmation");
        assert!(dialog.error.is_some());
        assert_eq!(dialog.files[0].1, "caption kept for review");
        drop(a.add_files(conv.clone(), vec![file.0.clone()]));
        assert_eq!(a.files.dialog.as_ref().unwrap().files.len(), 1, "choosing the changed path again reconfirms that file");
        assert_eq!(a.files.dialog.as_ref().unwrap().files[0].1, "caption kept for review");
        drop(a.update(old_send));
        assert!(a.files.uploads.get(&conv).is_none_or(Vec::is_empty), "a click from the old confirmation cannot send the new source");
        drop(a.on_attach(AttachMsg::Next));
        assert_eq!(a.files.uploads[&conv].len(), 1);
    }

    #[test]
    fn file_reselection_replaces_the_failed_row_and_preserves_its_caption() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let original = TempFile::new();
        let replacement = TempFile::new();
        drop(a.add_files(conv.clone(), vec![original.0.clone()]));
        drop(a.on_attach(AttachMsg::Caption("keep this caption".into())));
        std::fs::remove_file(&original.0).unwrap();
        drop(a.on_attach(AttachMsg::Next));
        assert!(a.files.dialog.as_ref().unwrap().error.is_some());
        let stale_send = a.files.dialog.as_ref().unwrap().message(AttachMsg::SendAll);
        drop(a.on_attach(AttachMsg::Reselect));
        let context = a.files.picking.clone().unwrap();
        drop(a.on_attach(AttachMsg::Picked(context, vec![replacement.0.clone()])));
        let d = a.files.dialog.as_ref().unwrap();
        assert_eq!(d.files, vec![(replacement.0.clone(), "keep this caption".into())]);
        assert!(d.error.is_none());
        drop(a.update(stale_send));
        assert!(a.files.uploads.get(&conv).is_none_or(Vec::is_empty));
        // Repeating the chooser and ordinary addition must not enqueue duplicates.
        drop(a.on_attach(AttachMsg::Reselect));
        let context = a.files.picking.clone().unwrap();
        drop(a.on_attach(AttachMsg::Picked(context, vec![replacement.0.clone()])));
        drop(a.add_files(conv.clone(), vec![replacement.0.clone()]));
        assert_eq!(a.files.dialog.as_ref().unwrap().files.len(), 1);
        drop(a.on_attach(AttachMsg::Next));
        assert_eq!(a.files.uploads[&conv].len(), 1);
        assert_eq!(a.files.uploads[&conv][0].title, "keep this caption");
    }

    #[test]
    fn selecting_many_images_keeps_only_the_current_preview_and_cancels_old_work() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let marker = TempFile::new();
        let dir = marker.0.with_extension("images");
        std::fs::create_dir(&dir).unwrap();
        let paths: Vec<_> = (0..1000).map(|i| {
            let path = dir.join(format!("image-{i}.png"));
            std::fs::write(&path, b"synthetic unpolled image").unwrap();
            path
        }).collect();
        let task = a.add_files(conv.clone(), paths.clone());
        assert!(task.units() <= 2, "one preview task plus focus, regardless of selected count");
        let d = a.files.dialog.as_ref().unwrap();
        assert_eq!(d.files.len(), 1000);
        assert_eq!(d.previews.len(), 1);
        let (epoch, version) = (d.epoch, d.versions[&paths[0]]);
        let old_handle = d.preview_handle.as_ref().unwrap().clone();
        // Advance before the first decode completes; old queued work must be canceled.
        drop(a.on_attach(AttachMsg::Next));
        assert!(old_handle.is_aborted());
        let d = a.files.dialog.as_ref().unwrap();
        assert_eq!(d.previews.len(), 1);
        assert!(d.previews.contains_key(&paths[1]));
        drop(a.on_attach(AttachMsg::LocalPreview(epoch, paths[0].clone(), version, Some(Image { width: 1, height: 1, rgba: vec![0; 4] }))));
        assert_eq!(a.files.dialog.as_ref().unwrap().previews.len(), 1, "a late old image cannot be retained");
        let handle = a.files.dialog.as_ref().unwrap().preview_handle.as_ref().unwrap().clone();
        drop(a.on_attach(AttachMsg::Cancel));
        assert!(handle.is_aborted());
        drop(task); // No decoder or transfer is polled by this resource-bound test.
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn changed_sources_do_not_restart_a_failed_upload_under_the_old_id() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let file = TempFile::new();
        drop(a.add_files(conv.clone(), vec![file.0.clone()]));
        drop(a.on_attach(AttachMsg::Next));
        let id = a.files.uploads[&conv][0].id;
        drop(a.on_attach_data(AttachData::Upload(conv.clone(), id, Box::new(Transfer::Done(Err(BackendError("synthetic refusal".into())))))));
        std::fs::write(&file.0, b"replacement contents for another intended attachment").unwrap();
        assert_eq!(a.on_attach(AttachMsg::RetryUpload(conv.clone(), id)).units(), 0);
        let row = &a.files.uploads[&conv][0];
        assert_eq!(row.id, id);
        assert!(row.handle.is_none() && row.error.is_some());
    }

    #[test]
    fn cancelled_download_cannot_complete_or_cancel_its_replacement() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let first = PathBuf::from("first-destination");
        let second = PathBuf::from("second-destination");
        let old_task = a.start_download(conv.clone(), 7, first.clone(), SaveMode::New);
        let (old, old_handle) = match &a.files.downloads[&(conv.clone(), 7)] {
            Download::Running { request, handle, .. } => (*request, handle.clone()),
            _ => panic!("first download"),
        };
        drop(a.on_attach(AttachMsg::CancelDownload(conv.clone(), 7, old)));
        assert!(old_handle.is_aborted());
        let current_task = a.start_download(conv.clone(), 7, second, SaveMode::New);
        let (current, handle) = match &a.files.downloads[&(conv.clone(), 7)] {
            Download::Running { request, handle, .. } => (*request, handle.clone()),
            _ => panic!("replacement download"),
        };
        assert_ne!(old, current);
        for stale in [Transfer::Progress(50, 100), Transfer::Done(Ok(first)),
            Transfer::Done(Err(BackendError("old failure".into())))] {
            drop(a.on_attach_data(AttachData::Download(conv.clone(), 7, old, stale)));
            assert!(matches!(a.files.downloads.get(&(conv.clone(), 7)),
                Some(Download::Running { request, done: 0, .. }) if *request == current));
        }
        drop(a.on_attach(AttachMsg::CancelDownload(conv.clone(), 7, old)));
        drop(a.on_attach(AttachMsg::DismissDownload(conv.clone(), 7, old)));
        assert!(!handle.is_aborted(), "old controls cannot abort the replacement");
        drop(a.on_attach(AttachMsg::CancelDownload(conv.clone(), 7, current)));
        assert!(handle.is_aborted(), "the current Cancel still aborts its transfer");
        assert!(!a.files.downloads.contains_key(&(conv, 7)));
        drop((old_task, current_task)); // No stream was polled and no file was written.
    }

    #[test]
    fn download_retries_keep_the_chosen_path_mode_and_exact_failed_request() {
        for mode in [SaveMode::New, SaveMode::Unique] {
            let (mut a, backend) = recorded_app("me", "chat");
            let conv = ConvId("chat".into());
            image_thread(&mut a, &conv, 1);
            let path = PathBuf::from("chosen-directory/custom-filename.png");
            let original = a.start_download(conv.clone(), 1, path.clone(), mode);
            let request = match a.files.downloads[&(conv.clone(), 1)] {
                Download::Running { request, .. } => request,
                _ => panic!("initial download"),
            };
            drop(a.on_attach_data(AttachData::Download(conv.clone(), 1, request,
                Transfer::Done(Err(BackendError("synthetic transfer failure".into()))))));
            let retry = a.on_attach(AttachMsg::RetryDownload(conv.clone(), 1, request));
            assert!(retry.units() > 0);
            assert_eq!(backend.download_requests(), vec![(conv.clone(), 1, path.clone(), mode); 2]);
            let current = match a.files.downloads[&(conv.clone(), 1)] {
                Download::Running { request, .. } => request,
                _ => panic!("retried download"),
            };
            drop(a.on_attach_data(AttachData::Download(conv.clone(), 1, current,
                Transfer::Done(Err(BackendError("synthetic second failure".into()))))));
            assert_eq!(a.on_attach(AttachMsg::RetryDownload(conv.clone(), 1, request)).units(), 0);
            a.selected = Some(ConvId("different-chat".into()));
            assert_eq!(a.on_attach(AttachMsg::RetryDownload(conv.clone(), 1, current)).units(), 0);
            a.selected = Some(conv.clone());
            a.threads.get_mut(&conv).unwrap().msgs.data.as_mut().unwrap()[0].body = Body::Deleted;
            assert_eq!(a.on_attach(AttachMsg::RetryDownload(conv, 1, current)).units(), 0);
            assert_eq!(backend.download_requests().len(), 2);
            drop((original, retry)); // No transfer was polled and no file was created.
        }
    }

    #[test]
    fn overwrite_retries_reopen_the_same_path_and_reject_stale_chooser_callbacks() {
        let (mut a, backend) = recorded_app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 1);
        let file = TempFile::new();
        let original = a.start_download(conv.clone(), 1, file.0.clone(), SaveMode::Replace);
        let request = match a.files.downloads[&(conv.clone(), 1)] {
            Download::Running { request, .. } => request,
            _ => panic!("initial download"),
        };
        drop(a.on_attach_data(AttachData::Download(conv.clone(), 1, request,
            Transfer::Done(Err(BackendError("synthetic failure".into()))))));
        let chooser = a.on_attach(AttachMsg::RetryDownload(conv.clone(), 1, request));
        let stale = a.files.picking.clone().unwrap();
        assert_eq!(stale.save_path.as_ref(), Some(&file.0));
        let replacement = a.on_attach(AttachMsg::RetryDownload(conv.clone(), 1, request));
        let current = a.files.picking.clone().unwrap();
        assert_ne!(stale, current);
        drop(a.on_attach(AttachMsg::SaveTo(stale, Some(file.0.clone()), SaveMode::Replace)));
        assert_eq!(backend.download_requests().len(), 1, "Retry waits for fresh overwrite consent");

        // The built-in fallback gets the same custom filename as the native chooser.
        drop(a.on_attach(AttachMsg::ShowPicker(current.clone())));
        let picker = a.files.picker.as_ref().unwrap();
        assert_eq!(picker.dir.as_path(), file.0.parent().unwrap());
        assert_eq!(picker.filename, file.0.file_name().unwrap().to_string_lossy());
        a.close_file_picker();
        drop(a.on_attach(AttachMsg::SaveTo(current, Some(file.0.clone()), SaveMode::Replace)));
        assert_eq!(backend.download_requests().len(), 1, "a canceled chooser cannot start the retry");
        let fresh = a.on_attach(AttachMsg::RetryDownload(conv.clone(), 1, request));
        let current = a.files.picking.clone().unwrap();
        drop(a.on_attach(AttachMsg::SaveTo(current, Some(file.0.clone()), SaveMode::Replace)));
        assert_eq!(backend.download_requests(), vec![(conv, 1, file.0.clone(), SaveMode::Replace); 2]);
        assert_eq!(std::fs::read_to_string(&file.0).unwrap(), "synthetic private file");
        drop((original, chooser, replacement, fresh)); // Neither native chooser nor transfer was polled.
    }

    #[test]
    fn retry_after_default_directory_failure_recreates_that_directory() {
        let (mut a, backend) = recorded_app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 1);
        let file = TempFile::new();
        let path = file.0.join("attachment.png");
        assert_eq!(a.download_to(conv.clone(), 1, DownloadTarget {
            dest: path.clone(), mode: SaveMode::Unique, create_directory: true,
        }).units(), 0);
        let request = match a.files.downloads[&(conv.clone(), 1)] {
            Download::Failed { request, .. } => request,
            _ => panic!("directory creation must fail while a file occupies its path"),
        };
        assert!(backend.download_requests().is_empty());
        std::fs::remove_file(&file.0).unwrap();

        let retry = a.on_attach(AttachMsg::RetryDownload(conv.clone(), 1, request));

        assert!(file.0.is_dir());
        assert_eq!(backend.download_requests(), vec![(conv, 1, path, SaveMode::Unique)]);
        drop(retry); // No transfer was polled.
        std::fs::remove_dir(&file.0).unwrap();
    }

    #[test]
    fn accepted_native_save_remembers_its_directory_but_stale_or_canceled_saves_do_not() {
        let (mut a, backend) = recorded_app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 1);
        let previous = PathBuf::from("previous-directory");
        a.files.last_save_dir = Some(previous.clone());
        let stale = a.file_context(PickMode::Save(conv.clone(), 1)).unwrap();
        let current = a.file_context(PickMode::Save(conv.clone(), 1)).unwrap();
        drop(a.on_attach(AttachMsg::SaveTo(stale, Some("stale-directory/file.png".into()), SaveMode::New)));
        assert_eq!(a.files.last_save_dir.as_ref(), Some(&previous));
        drop(a.on_attach(AttachMsg::SaveTo(current, None, SaveMode::New)));
        assert_eq!(a.files.last_save_dir.as_ref(), Some(&previous));
        let current = a.file_context(PickMode::Save(conv.clone(), 1)).unwrap();
        a.selected = Some(ConvId("different-chat".into()));
        drop(a.on_attach(AttachMsg::SaveTo(current, Some("wrong-chat/file.png".into()), SaveMode::New)));
        assert_eq!(a.files.last_save_dir.as_ref(), Some(&previous));
        assert!(backend.download_requests().is_empty());

        a.selected = Some(conv.clone());
        let current = a.file_context(PickMode::Save(conv.clone(), 1)).unwrap();
        let directory = PathBuf::from("chosen-directory");
        let destination = directory.join("custom-name.png");
        let download = a.on_attach(AttachMsg::SaveTo(current, Some(destination.clone()), SaveMode::New));
        assert_eq!(a.files.last_save_dir.as_ref(), Some(&directory));
        assert_eq!(backend.download_requests(), vec![(conv, 1, destination, SaveMode::New)]);
        let chooser = a.on_attach(AttachMsg::SaveAs(1));
        assert_eq!(a.files.picking.as_ref().unwrap().save_path, Some(directory.join("photo.png")));
        drop((download, chooser)); // No transfer or native chooser was polled.
    }

    #[test]
    fn accepted_native_attachment_remembers_its_directory_after_acceptance_guards() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        let file = TempFile::new();
        let invalid = file.0.join("not-a-file");
        let previous = PathBuf::from("previous-attach-directory");
        a.files.last_dir = Some(previous.clone());
        let stale = open(&mut a);
        let current = a.file_context(PickMode::Open).unwrap();
        drop(a.on_attach(AttachMsg::Picked(stale, vec![file.0.clone()])));
        assert_eq!(a.files.last_dir.as_ref(), Some(&previous));
        drop(a.on_attach(AttachMsg::Picked(current, vec![])));
        assert_eq!(a.files.last_dir.as_ref(), Some(&previous));

        let current = a.file_context(PickMode::Open).unwrap();
        a.selected = Some(ConvId("different-chat".into()));
        drop(a.on_attach(AttachMsg::Picked(current, vec![file.0.clone()])));
        assert_eq!(a.files.last_dir.as_ref(), Some(&previous));
        assert!(a.files.dialog.as_ref().unwrap().files.is_empty());
        a.selected = Some(conv);
        let current = a.file_context(PickMode::Open).unwrap();
        drop(a.on_attach(AttachMsg::Picked(current, vec![invalid.clone()])));
        assert_eq!(a.files.last_dir.as_ref(), Some(&previous), "a rejected path is not a chosen directory");

        let current = a.file_context(PickMode::Open).unwrap();
        drop(a.on_attach(AttachMsg::Picked(current, vec![invalid, file.0.clone()])));
        let chosen = file.0.parent().unwrap().to_path_buf();
        assert_eq!(a.files.last_dir.as_ref(), Some(&chosen));
        assert_eq!(a.files.dialog.as_ref().unwrap().files[0].0, file.0);
        let next = a.file_context(PickMode::Open).unwrap();
        drop(a.show_picker(next));
        assert_eq!(a.files.picker.as_ref().unwrap().dir, chosen, "the next attach browser starts in the accepted file's directory");
    }

    #[tokio::test]
    async fn completed_upload_scrolls_only_its_visible_chat() {
        for (selected, tab, scroll) in [
            ("other-chat", Tab::Chat, false),
            ("upload-chat", Tab::Settings, false),
            ("upload-chat", Tab::Chat, true),
        ] {
            let mut a = app("me", selected);
            a.people.tab = tab;
            let conv = ConvId("upload-chat".into());
            let id = OutboxId([8; 16]);
            a.files.uploads.insert(conv.clone(), vec![Upload {
                id, path: PathBuf::from("synthetic.txt"), title: String::new(), done: 0, total: 0,
                error: None, handle: None, version: None,
            }]);
            let mut thread = Thread::default();
            thread.msgs.data = Some(Vec::new());
            a.threads.insert(conv.clone(), thread);
            let message = ChatMessage {
                id: 9, sender: "me".into(), sender_device: String::new(), outbox_id: Some(id), ts: 1,
                body: Body::Attachment(Attachment { filename: "synthetic.txt".into(), title: String::new(), size: 10,
                    mime_type: "text/plain".into(), dims: None, preview: None, ready: true }),
                edited: false, verification: Verification::Verified, reactions: Vec::new(), reply_to: None,
                explode: None, sender_is_bot: false, bot: None,
            };
            let task = a.on_attach_data(AttachData::Upload(conv.clone(), id, Box::new(Transfer::Done(Ok(message)))));
            let actions: Vec<_> = match iced_runtime::task::into_stream(task) {
                Some(stream) => stream.collect().await,
                None => Vec::new(),
            };
            assert_eq!(actions.iter().any(|action| matches!(action, iced_runtime::Action::Widget(_))), scroll);
            assert_eq!(a.threads[&conv].msgs.data.as_ref().unwrap().len(), 1);
            assert!(a.files.uploads[&conv].is_empty());
        }
    }

    fn completed_upload(a: &mut App, conv: &ConvId, message_id: MsgId) -> AttachData {
        let id = OutboxId([8; 16]);
        a.files.uploads.insert(conv.clone(), vec![Upload {
            id, path: PathBuf::from("synthetic.txt"), title: String::new(), done: 0, total: 0,
            error: None, handle: None, version: None,
        }]);
        let message = ChatMessage {
            id: message_id, sender: "me".into(), sender_device: String::new(), outbox_id: Some(id), ts: 1,
            body: Body::Attachment(Attachment { filename: "synthetic.txt".into(), title: String::new(), size: 10,
                mime_type: "text/plain".into(), dims: None, preview: None, ready: true }),
            edited: false, verification: Verification::Verified, reactions: Vec::new(), reply_to: None,
            explode: None, sender_is_bot: false, bot: None,
        };
        AttachData::Upload(conv.clone(), id, Box::new(Transfer::Done(Ok(message))))
    }

    fn posted_upload(a: &mut App, conv: &ConvId, message_id: MsgId) -> (OutboxId, ChatMessage, TempFile) {
        match completed_upload(a, conv, message_id) {
            AttachData::Upload(_, id, transfer) => match *transfer {
                Transfer::Done(Ok(message)) => {
                    let source = TempFile::new();
                    let row = &mut a.files.uploads.get_mut(conv).unwrap()[0];
                    row.path = source.0.clone();
                    row.version = Some(FileVersion::from_metadata(&std::fs::metadata(&source.0).unwrap()));
                    (id, message, source)
                }
                _ => unreachable!(),
            },
            _ => unreachable!(),
        }
    }

    #[test]
    fn an_authenticated_own_message_retires_an_upload_before_or_after_its_ambiguous_error() {
        for error_first in [false, true] {
            let mut a = app("me", "chat");
            let conv = ConvId("chat".into());
            image_thread(&mut a, &conv, 2);
            let (id, message, _source) = posted_upload(&mut a, &conv, 100);
            let pending = a.start_upload(conv.clone(), id);
            let handle = a.files.uploads[&conv][0].handle.as_ref().unwrap().clone();
            if error_first {
                drop(a.on_data(Data::Attach(AttachData::Upload(conv.clone(), id,
                    Box::new(Transfer::Done(Err(BackendError("post response lost".into()))))))));
                assert!(a.files.uploads[&conv][0].error.is_some());
            }
            drop(a.on_data(Data::Event(Event::NewMessage(conv.clone(), message.clone()))));
            assert!(a.files.uploads[&conv].is_empty());
            if !error_first { assert!(handle.is_aborted(), "accepted push cancels remaining transfer/readback work"); }
            drop(a.on_data(Data::Attach(AttachData::Upload(conv.clone(), id,
                Box::new(Transfer::Done(Err(BackendError("late post response lost".into()))))))));
            drop(a.on_data(Data::Event(Event::NewMessage(conv.clone(), message))));
            assert!(a.files.uploads[&conv].is_empty(), "late errors cannot restore a delivered row");
            assert_eq!(a.on_attach(AttachMsg::RetryUpload(conv.clone(), id)).units(), 0);
            assert_eq!(a.threads[&conv].msgs.data.as_ref().unwrap().iter().filter(|m| m.id == 100).count(), 1);
            drop(pending); // No transfer was polled or posted.
        }
    }

    #[test]
    fn upload_reconciliation_requires_our_authenticated_header_and_the_exact_conversation_and_id() {
        for mismatch in ["sender", "unsigned", "conversation", "outbox"] {
            let mut a = app("me", "chat");
            let conv = ConvId("chat".into());
            let (id, mut message, _source) = posted_upload(&mut a, &conv, 100);
            let pending = a.start_upload(conv.clone(), id);
            let handle = a.files.uploads[&conv][0].handle.as_ref().unwrap().clone();
            let mut incoming = conv.clone();
            match mismatch {
                "sender" => message.sender = "someone_else".into(),
                "unsigned" => message.outbox_id = None,
                "conversation" => incoming = ConvId("other-chat".into()),
                "outbox" => message.outbox_id = Some(OutboxId([9; 16])),
                _ => unreachable!(),
            }
            drop(a.on_data(Data::Event(Event::NewMessage(incoming, message))));
            assert_eq!(a.files.uploads[&conv].len(), 1, "{mismatch}");
            assert!(!handle.is_aborted(), "{mismatch}");
            drop(a.on_attach(AttachMsg::CancelUpload(conv.clone(), id)));
            assert!(handle.is_aborted());
            drop(pending);
        }
    }

    #[test]
    fn a_verified_readback_reconciles_uploads_without_installing_a_stale_history_window() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 2);
        a.threads.get_mut(&conv).unwrap().newer = true;
        a.threads.get_mut(&conv).unwrap().newer_cursor = Some(2);
        let (id, message, _source) = posted_upload(&mut a, &conv, 100);
        let pending = a.start_upload(conv.clone(), id);
        let handle = a.files.uploads[&conv][0].handle.as_ref().unwrap().clone();
        drop(a.on_data(Data::Thread(conv.clone(), 999, Ok((vec![message], Some(50))))));
        assert!(a.files.uploads[&conv].is_empty());
        assert!(handle.is_aborted());
        assert_eq!(a.threads[&conv].msgs.data.as_ref().unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), [1, 2]);
        assert!(a.threads[&conv].newer);
        assert_eq!(a.threads[&conv].newer_cursor, Some(2));
        drop(pending);

        // Its own successful response must retain the row through normalization so
        // the existing upload handler can install and settle the returned message.
        a.threads.get_mut(&conv).unwrap().newer = false;
        let completion = completed_upload(&mut a, &conv, 101);
        drop(a.on_data(Data::Attach(completion)));
        assert!(a.files.uploads[&conv].is_empty());
        assert!(matches!(a.msg(&conv, 101).map(|m| &m.body), Some(Body::Attachment(_))));
    }

    async fn has_widget_action(task: Task<Msg>) -> bool {
        let actions: Vec<_> = match iced_runtime::task::into_stream(task) {
            Some(stream) => stream.collect().await,
            None => Vec::new(),
        };
        actions.iter().any(|action| matches!(action, iced_runtime::Action::Widget(_)))
    }

    #[tokio::test]
    async fn completed_upload_does_not_bridge_a_detached_history_gap_or_scroll_it() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 2);
        let thread = a.threads.get_mut(&conv).unwrap();
        thread.newer = true;
        thread.newer_cursor = Some(2);
        let mut summary = super::super::tests::summary(&conv);
        (summary.read_upto, summary.max_id, summary.unread, summary.unread_total) = (2, 100, true, Some(98));
        a.inbox.data = Some(vec![summary]);
        a.foreground = true;
        a.focused = true;

        let result = completed_upload(&mut a, &conv, 100);
        assert!(!has_widget_action(a.on_attach_data(result)).await);
        assert_eq!(a.threads[&conv].msgs.data.as_ref().unwrap().iter().map(|message| message.id).collect::<Vec<_>>(), [1, 2]);
        drop(a.mark_read());
        assert_eq!(a.conv(&conv).unwrap().read_upto, 2, "unseen history must not become read");
        assert!(a.files.uploads[&conv].is_empty());
    }

    #[tokio::test]
    async fn completed_upload_does_not_scroll_to_a_live_end_that_was_trimmed() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, super::super::window::MAX_LOADED as u64);
        a.threads.get_mut(&conv).unwrap().from_bottom = 1e9;
        let result = completed_upload(&mut a, &conv, 5000);
        let actions: Vec<_> = iced_runtime::task::into_stream(a.on_attach_data(result)).unwrap().collect().await;
        assert!(a.threads[&conv].newer, "bounding retained the history being read");
        assert!(a.msg(&conv, 5000).is_none());
        assert_eq!(actions.iter().filter(|action| matches!(action, iced_runtime::Action::Widget(_))).count(), 1,
            "keep the viewport with one compensating scroll; do not jump to the detached tail");
    }

    #[tokio::test]
    async fn completed_upload_wins_over_the_page_fetched_before_it_finished() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 2);
        a.threads.get_mut(&conv).unwrap().newer = true;
        drop(a.jump_to(conv.clone(), 9, None));
        let request = a.threads[&conv].around.unwrap().0;
        let stale = match completed_upload(&mut a, &conv, 9) {
            AttachData::Upload(_, _, transfer) => match *transfer {
                Transfer::Done(Ok(mut message)) => {
                    message.body = Body::Text("stale attachment placeholder".into());
                    message
                }
                _ => unreachable!(),
            },
            _ => unreachable!(),
        };
        let result = completed_upload(&mut a, &conv, 9);
        assert!(!has_widget_action(a.on_attach_data(result)).await);
        assert!(a.threads[&conv].during.contains_key(&9));
        drop(a.on_data(Data::Around(conv.clone(), request, Ok((vec![stale], Some(8), None)))));
        assert!(matches!(&a.msg(&conv, 9).unwrap().body, Body::Attachment(attachment) if attachment.filename == "synthetic.txt"));
        assert!(a.threads[&conv].during.is_empty());
    }

    #[tokio::test]
    async fn delayed_upload_result_preserves_a_newer_explicit_mark_unread() {
        let mut a = app("me", "chat");
        let conv = ConvId("chat".into());
        image_thread(&mut a, &conv, 2);
        a.kept_unread = Some((conv.clone(), 9));
        let thread = a.threads.get_mut(&conv).unwrap();
        (thread.new_after, thread.marked_unread) = (Some(1), true);
        let result = completed_upload(&mut a, &conv, 9);
        assert!(!has_widget_action(a.on_attach_data(result)).await);
        assert_eq!(a.kept_unread, Some((conv.clone(), 9)));
        assert_eq!(a.threads[&conv].new_after, Some(1));
        assert!(a.threads[&conv].marked_unread);

        let result = completed_upload(&mut a, &conv, 10);
        assert!(has_widget_action(a.on_attach_data(result)).await);
        assert!(a.kept_unread.is_none());
        assert_eq!(a.threads[&conv].new_after, None);
        assert!(!a.threads[&conv].marked_unread);
    }

    #[test]
    fn native_picker_results_are_bound_to_the_session_and_dialog() {
        let mut a = app("first_account", "first_conversation");
        let path = TempFile::new();
        let old = open(&mut a);
        let old_path = a.files.dialog.as_ref().unwrap().message(AttachMsg::Path("old dialog path".into()));
        a.end_session();
        let _ = a.enter_main(Account { username: "different_account".into() });
        a.selected = Some(ConvId("different_conversation".into()));
        let _ = a.update(Msg::Attach(AttachMsg::Picked(old.clone(), vec![path.0.clone()])));
        let _ = a.update(Msg::Attach(AttachMsg::ShowPicker(old.clone())));
        assert!(a.files.dialog.is_none() && a.files.picker.is_none());
        let current = open(&mut a);
        let _ = a.update(Msg::Attach(AttachMsg::Picked(old, vec![path.0.clone()])));
        let _ = a.update(old_path);
        let d = a.files.dialog.as_ref().unwrap();
        assert!(d.files.is_empty() && d.path.is_empty());
        assert_eq!(a.files.picking.as_ref(), Some(&current));
        let _ = a.update(Msg::Attach(AttachMsg::Picked(current, vec![path.0.clone()])));
        assert_eq!(a.files.dialog.as_ref().unwrap().files[0].0, path.0);
    }

    #[test]
    fn cancelled_picker_and_preview_cannot_affect_a_reopened_dialog() {
        let mut a = app("me", "c");
        let path = TempFile::new();
        let old = open(&mut a);
        let epoch = a.files.dialog.as_ref().unwrap().epoch;
        let close = a.files.dialog.as_ref().unwrap().message(AttachMsg::Cancel);
        let _ = a.update(close.clone());
        let current = open(&mut a);
        let _ = a.update(close);
        let _ = a.update(Msg::Attach(AttachMsg::Picked(old, vec![path.0.clone()])));
        assert!(a.files.dialog.as_ref().unwrap().files.is_empty());
        assert_eq!(a.files.picking.as_ref(), Some(&current));
        let d = a.files.dialog.as_mut().unwrap();
        let version = FileVersion::from_metadata(&std::fs::metadata(&path.0).unwrap());
        d.files.push((path.0.clone(), String::new()));
        d.versions.insert(path.0.clone(), version);
        d.previews.insert(path.0.clone(), None);
        let current_epoch = d.epoch;
        let image = Image { width: 1, height: 1, rgba: vec![1, 2, 3, 255] };
        let _ = a.update(Msg::Attach(AttachMsg::LocalPreview(epoch, path.0.clone(), version, Some(image.clone()))));
        assert!(a.files.dialog.as_ref().unwrap().previews[&path.0].is_none());
        let _ = a.update(Msg::Attach(AttachMsg::LocalPreview(current_epoch, path.0.clone(), version, Some(image.clone()))));
        assert!(a.files.dialog.as_ref().unwrap().previews[&path.0].is_some());
        std::fs::write(&path.0, b"a newly selected source version").unwrap();
        let replacement = FileVersion::from_metadata(&std::fs::metadata(&path.0).unwrap());
        let d = a.files.dialog.as_mut().unwrap();
        d.versions.insert(path.0.clone(), replacement);
        d.previews.insert(path.0.clone(), None);
        drop(a.update(Msg::Attach(AttachMsg::LocalPreview(current_epoch, path.0.clone(), version, Some(image.clone())))));
        assert!(a.files.dialog.as_ref().unwrap().previews[&path.0].is_none(), "a late old-version preview cannot replace the selected source's preview");
        drop(a.update(Msg::Attach(AttachMsg::LocalPreview(current_epoch, path.0.clone(), replacement, Some(image)))));
        assert!(a.files.dialog.as_ref().unwrap().previews[&path.0].is_some());
    }

    #[test]
    fn a_late_save_cannot_download_in_a_new_session_or_replace_a_new_request() {
        let mut a = app("me", "c");
        let mode = PickMode::Save(ConvId("c".into()), 7);
        let old = a.file_context(mode.clone()).unwrap();
        a.end_session();
        let _ = a.enter_main(Account { username: "other_account".into() });
        a.selected = Some(ConvId("c".into()));
        let current = a.file_context(mode).unwrap();
        let path = std::env::temp_dir().join("rustkeybase-stale-save-must-not-be-written");
        let _ = a.update(Msg::Attach(AttachMsg::SaveTo(old.clone(), Some(path.clone()), SaveMode::Replace)));
        let _ = a.update(Msg::Attach(AttachMsg::SaveTo(old, None, SaveMode::Replace)));
        assert!(a.files.downloads.is_empty());
        assert_eq!(a.files.picking.as_ref(), Some(&current));
        let _ = a.update(Msg::Attach(AttachMsg::SaveTo(current, Some(path), SaveMode::New)));
        assert!(matches!(a.files.downloads.get(&(ConvId("c".into()), 7)), Some(Download::Running { .. })));
    }

    #[test]
    fn queued_attachment_controls_belong_to_their_original_caption_and_recipient() {
        let mut a = app("me", "c");
        let path = TempFile::new();
        let second = TempFile::new();
        let context = open(&mut a);
        let _ = a.update(Msg::Attach(AttachMsg::Picked(context, vec![path.0.clone(), second.0.clone()])));
        let d = a.files.dialog.as_ref().unwrap();
        let old_caption = d.message(AttachMsg::Caption("caption of the first file".into()));
        let next = d.message(AttachMsg::Next);
        let _ = a.update(next.clone());
        let _ = a.update(old_caption);
        let _ = a.update(next);
        let d = a.files.dialog.as_ref().unwrap();
        assert_eq!(d.index, 1);
        assert!(d.files[1].1.is_empty());
        assert!(a.files.uploads.is_empty(), "Next and stale caption/Next callbacks must not send files");
        let context = open(&mut a);
        let _ = a.update(Msg::Select(ConvId("different".into())));
        let _ = a.update(Msg::Attach(AttachMsg::Picked(context, vec![path.0.clone()])));
        assert!(a.files.dialog.is_none() && a.files.picking.is_none());
    }


    #[test]
    fn closing_or_replacing_picker_intent_aborts_its_native_future() {
        let mut a = app("me", "c");
        let _ = open(&mut a);
        let first = a.files.picking_handle.as_ref().unwrap().clone();
        let _ = a.on_attach(AttachMsg::Browse);
        assert!(first.is_aborted(), "a superseded chooser stops running");
        let second = a.files.picking_handle.as_ref().unwrap().clone();
        let _ = a.update(Msg::CancelCompose);
        assert!(second.is_aborted(), "Esc dismisses the attach dialog and its chooser intent");
        assert!(a.files.dialog.is_none() && a.files.picking.is_none());
        let _ = open(&mut a);
        let third = a.files.picking_handle.as_ref().unwrap().clone();
        let _ = a.update(Msg::Lock);
        assert!(third.is_aborted(), "locking cancels the chooser future");
    }


    #[test]
    fn escape_cancels_a_native_save_even_before_a_fallback_picker_exists() {
        let mut a = app("me", "c");
        let context = a.file_context(PickMode::Save(ConvId("c".into()), 7)).unwrap();
        let _ = a.watch_file_picker(Task::future(std::future::pending::<Msg>()));
        let handle = a.files.picking_handle.as_ref().unwrap().clone();
        assert!(a.files.dialog.is_none() && a.files.picker.is_none());
        let _ = a.update(Msg::CancelCompose);
        assert!(handle.is_aborted());
        assert!(a.files.picking.is_none());
        let _ = a.update(Msg::Attach(AttachMsg::SaveTo(
            context, Some(std::env::temp_dir().join("stale-native-save")), SaveMode::Replace,
        )));
        assert!(a.files.downloads.is_empty());
    }


    #[test]
    fn chooser_callbacks_cannot_start_work_during_orderly_quit() {
        let mut a = app("me", "c");
        let context = a.file_context(PickMode::Save(ConvId("c".into()), 7)).unwrap();
        a.secret_clip.closing = true;
        let _ = a.update(Msg::Attach(AttachMsg::SaveTo(
            context, Some(std::env::temp_dir().join("stale-save-during-quit")), SaveMode::Replace,
        )));
        assert!(a.files.downloads.is_empty());
        assert!(a.file_context(PickMode::Save(ConvId("c".into()), 8)).is_none());
    }

}
