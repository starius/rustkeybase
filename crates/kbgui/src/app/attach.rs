//! Attachments: inline previews, downloads, the attach dialog and uploads.
//!
//! Previews are decrypted and decoded in memory only (dropped on lock). Downloads go to the
//! Downloads folder, or to a file chosen in the save dialog; uploads come from the file
//! dialog, a typed path, or files dropped onto the window. The dialogs are the desktop's
//! (through the xdg-desktop-portal) or, without a portal, the built-in browser
//! ([`super::picker`]). For tests, `RUSTKEYBASE_TEST_PICK_FILE` (paths separated by the OS
//! path separator) replaces the open dialog and `RUSTKEYBASE_TEST_SAVE_PATH` the save dialog.

use std::collections::HashMap;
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
    Failed,
}

#[derive(Debug)]
pub enum Download {
    Running {
        done: u64,
        total: u64,
        handle: iced::task::Handle,
    },
    Saved(PathBuf),
    Failed(String),
}

#[derive(Debug)]
pub struct Upload {
    pub id: OutboxId,
    pub path: PathBuf,
    pub title: String,
    pub done: u64,
    pub total: u64,
    pub error: Option<String>,
    handle: Option<iced::task::Handle>,
}

impl Upload {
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
    pub conv: ConvId,
    pub files: Vec<(PathBuf, String)>,
    pub index: usize,
    /// A path typed by hand (when no file dialog is available).
    pub path: String,
    pub error: Option<String>,
    /// Previews of the chosen images (decoded on the bounded pool); `None` while loading,
    /// absent when there is none.
    pub previews: HashMap<PathBuf, Option<image::Handle>>,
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
    /// The built-in file browser, when open.
    pub picker: Option<FilePicker>,
    /// Where the browser last attached from / saved to.
    pub last_dir: Option<PathBuf>,
    pub last_save_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub enum AttachMsg {
    /// The composer's attach button: open the dialog and the native picker.
    Open,
    Picked(Vec<PathBuf>),
    Dropped(PathBuf),
    Path(String),
    AddPath,
    Browse,
    /// Open the built-in file browser.
    ShowPicker(PickMode),
    Picker(PickerMsg),
    Caption(String),
    /// Send this file and go to the next (or close after the last).
    Next,
    SendAll,
    Cancel,
    Download(MsgId),
    SaveAs(MsgId),
    /// Save to this path (`None`: cancelled). `Replace` only with the user's consent to
    /// overwrite (the portal's dialog asks itself; ours asks when the file exists).
    SaveTo(ConvId, MsgId, Option<PathBuf>, SaveMode),
    LocalPreview(PathBuf, Option<Image>),
    CancelDownload(ConvId, MsgId),
    DismissDownload(ConvId, MsgId),
    ShowInFolder(PathBuf),
    CancelUpload(ConvId, OutboxId),
    RetryUpload(ConvId, OutboxId),
}

#[derive(Debug, Clone)]
pub enum AttachData {
    Preview(ConvId, MsgId, Res<Image>),
    Download(ConvId, MsgId, Transfer<PathBuf>),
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

impl Dialog {
    fn new(conv: ConvId) -> Dialog {
        Dialog {
            conv,
            files: vec![],
            index: 0,
            path: String::new(),
            error: None,
            previews: HashMap::new(),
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
fn pick_files(start: PathBuf) -> Task<Msg> {
    if let Some(v) = std::env::var_os("RUSTKEYBASE_TEST_PICK_FILE") {
        let paths: Vec<PathBuf> = std::env::split_paths(&v).collect();
        return Task::done(wrap(AttachMsg::Picked(paths)));
    }
    Task::perform(picker::choose_files(start), wrap)
}

/// "Save as" dialog (or the test override).
fn pick_save(conv: ConvId, id: MsgId, dir: PathBuf, name: String) -> Task<Msg> {
    if let Some(p) = std::env::var_os("RUSTKEYBASE_TEST_SAVE_PATH") {
        return Task::done(wrap(AttachMsg::SaveTo(
            conv,
            id,
            Some(PathBuf::from(p)),
            SaveMode::Replace,
        )));
    }
    Task::perform(picker::choose_save(conv, id, dir, name), wrap)
}

impl App {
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

    /// Fetch the previews of the open conversation's image attachments not fetched yet.
    pub(super) fn fetch_previews(&mut self) -> Task<Msg> {
        let Some(conv) = self.selected.clone() else {
            return Task::none();
        };
        let Some(t) = self.threads.get(&conv) else {
            return Task::none();
        };
        let in_flight = self
            .files
            .previews
            .values()
            .filter(|p| matches!(p, Preview::Loading))
            .count();
        // The rows laid out (on screen or about to be), newest first.
        let want: Vec<MsgId> = t
            .render_range()
            .rev()
            .filter_map(|i| t.row_msg(i))
            .filter(|m| matches!(&m.body, Body::Attachment(a) if a.ready && a.preview.is_some()))
            .map(|m| m.id)
            .filter(|id| !self.files.previews.contains_key(&(conv.clone(), *id)))
            .take(PREVIEWS_IN_FLIGHT.saturating_sub(in_flight))
            .collect();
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
        if matches!(
            self.files.downloads.get(&(conv.clone(), id)),
            Some(Download::Running { .. })
        ) {
            return Task::none();
        }
        let total = self.attachment(&conv, id).map_or(0, |a| a.size);
        let s = self.backend.download(conv.clone(), id, dest, mode);
        let c = conv.clone();
        let (task, handle) = self.spawn_stream(s, move |t| AttachData::Download(c.clone(), id, t));
        if let Some(handle) = handle {
            self.files.downloads.insert(
                (conv, id),
                Download::Running {
                    done: 0,
                    total,
                    handle,
                },
            );
        }
        task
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
        let s = self
            .backend
            .upload(conv.clone(), id, u.path.clone(), u.title.clone());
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

    /// Queue `files` for `conv`'s upload dialog (opening it).
    fn add_files(&mut self, conv: ConvId, paths: Vec<PathBuf>) -> Task<Msg> {
        let d = self.files.dialog.get_or_insert_with(|| Dialog::new(conv));
        let mut tasks = vec![operation::focus(CAPTION_ID)];
        for p in paths {
            if p.is_file() {
                if is_image(&p) && !d.previews.contains_key(&p) {
                    d.previews.insert(p.clone(), None);
                    let q = p.clone();
                    tasks.push(Task::perform(
                        kbcore::attachments::decode_local_preview(p.clone()),
                        move |r| {
                            let img = r.ok().map(|(width, height, rgba)| Image {
                                width,
                                height,
                                rgba,
                            });
                            wrap(AttachMsg::LocalPreview(q.clone(), img))
                        },
                    ));
                }
                d.files.push((p, String::new()));
                d.error = None;
            } else {
                d.error = Some(format!("Not a file: {}", p.display()));
            }
        }
        Task::batch(tasks)
    }

    /// Start uploading the dialog's file `i`.
    fn send_file(&mut self, d: &Dialog, i: usize) -> Task<Msg> {
        let Some((path, title)) = d.files.get(i) else {
            return Task::none();
        };
        let id = OutboxId::random();
        let total = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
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
                handle: None,
            });
        self.start_upload(d.conv.clone(), id)
    }

    pub(super) fn on_attach(&mut self, m: AttachMsg) -> Task<Msg> {
        match m {
            AttachMsg::Open => {
                let Some(conv) = self.selected.clone() else {
                    return Task::none();
                };
                if self.files.dialog.is_none() {
                    self.files.dialog = Some(Dialog::new(conv));
                }
                return pick_files(self.files.last_dir.clone().unwrap_or_else(picker::home_dir));
            }
            AttachMsg::Browse => {
                return pick_files(self.files.last_dir.clone().unwrap_or_else(picker::home_dir));
            }
            AttachMsg::ShowPicker(mode) => return self.show_picker(mode),
            AttachMsg::Picker(m) => return self.on_picker(m),
            AttachMsg::Picked(paths) => {
                let Some(conv) = self
                    .files
                    .dialog
                    .as_ref()
                    .map(|d| d.conv.clone())
                    .or(self.selected.clone())
                else {
                    return Task::none();
                };
                if !paths.is_empty() {
                    return self.add_files(conv, paths);
                }
            }
            AttachMsg::Dropped(p) => {
                if !matches!(self.screen, Screen::Main) || self.session.is_none() {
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
                let Some(mut d) = self.files.dialog.take() else {
                    return Task::none();
                };
                if d.files.is_empty() {
                    self.files.dialog = Some(d);
                    return self.on_attach(AttachMsg::AddPath);
                }
                let task = self.send_file(&d, d.index);
                d.index += 1;
                if d.index < d.files.len() {
                    self.files.dialog = Some(d);
                    return Task::batch([task, operation::focus(CAPTION_ID)]);
                }
                return Task::batch([task, operation::focus(COMPOSER_ID)]);
            }
            AttachMsg::SendAll => {
                let Some(d) = self.files.dialog.take() else {
                    return Task::none();
                };
                let tasks: Vec<_> = (d.index..d.files.len())
                    .map(|i| self.send_file(&d, i))
                    .collect();
                return Task::batch(tasks);
            }
            AttachMsg::Cancel => self.files.dialog = None,
            AttachMsg::Download(id) => {
                let Some(conv) = self.selected.clone() else {
                    return Task::none();
                };
                let Some(a) = self.attachment(&conv, id) else {
                    return Task::none();
                };
                let dir = downloads_dir();
                if let Err(e) = std::fs::create_dir_all(&dir) {
                    kbcore::log_warn!("creating the downloads folder failed: io: {:?}", e.kind());
                    self.files.downloads.insert(
                        (conv, id),
                        Download::Failed(format!("{}: {e}", dir.display())),
                    );
                    return Task::none();
                }
                // Never overwrites: the backend reserves a free name atomically.
                let dest = dir.join(safe_filename(&a.filename));
                return self.start_download(conv, id, dest, SaveMode::Unique);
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
                return pick_save(conv, id, dir, name);
            }
            // The user chose (and confirmed) this path in the save dialog.
            AttachMsg::SaveTo(conv, id, Some(dest), mode) => {
                return self.start_download(conv, id, dest, mode);
            }
            AttachMsg::LocalPreview(p, img) => {
                if let Some(d) = &mut self.files.dialog {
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
            AttachMsg::SaveTo(_, _, None, _) => {}
            AttachMsg::CancelDownload(conv, id) => {
                if let Some(Download::Running { handle, .. }) =
                    self.files.downloads.remove(&(conv, id))
                {
                    // Dropping the transfer removes the partial file.
                    handle.abort();
                }
            }
            AttachMsg::DismissDownload(conv, id) => {
                self.files.downloads.remove(&(conv, id));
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

    /// Drop the decoded preview of a message (exploded); a late decode is then ignored.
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
                        if self.make_room(&key.0, bytes) {
                            self.files.preview_bytes += bytes;
                            Preview::Ready(
                                image::Handle::from_rgba(img.width, img.height, img.rgba),
                                img.width,
                                img.height,
                            )
                        } else {
                            Preview::Failed
                        }
                    }
                    Err(_) => Preview::Failed,
                };
                self.files.previews.insert(key, p);
            }
            AttachData::Download(conv, id, t) => {
                let key = (conv, id);
                let Some(Download::Running { done, total, .. }) =
                    self.files.downloads.get_mut(&key)
                else {
                    return Task::none();
                };
                match t {
                    Transfer::Progress(d, t) => (*done, *total) = (d, t),
                    Transfer::Done(Ok(path)) => {
                        self.files.downloads.insert(key, Download::Saved(path));
                    }
                    Transfer::Done(Err(e)) => {
                        self.files.downloads.insert(key, Download::Failed(e.0));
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
                        if let Some(t) = self.threads.get_mut(&conv) {
                            t.new_after = None;
                            t.msgs.push(m);
                        }
                        return to_bottom();
                    }
                }
            }
        }
        Task::none()
    }

    /// Free decoded previews of other conversations until `bytes` more fit the budget. False if
    /// they still don't.
    fn make_room(&mut self, keep: &ConvId, bytes: u64) -> bool {
        if self.files.preview_bytes + bytes <= MAX_PREVIEW_BYTES {
            return true;
        }
        let evict: Vec<(ConvId, MsgId)> = self
            .files
            .previews
            .iter()
            .filter(|((c, _), p)| c != keep && matches!(p, Preview::Ready(..)))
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
}
