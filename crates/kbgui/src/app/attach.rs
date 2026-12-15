//! Attachments: inline previews, downloads, the attach dialog and uploads.
//!
//! Previews are decrypted and decoded in memory only (dropped on lock). Downloads go to the
//! Downloads folder, or to a file chosen in the native save dialog; uploads come from the
//! native file picker, a typed path, or files dropped onto the window. For tests without a
//! portal, `RUSTKEYBASE_TEST_PICK_FILE` (paths separated by the OS path separator) replaces the
//! open dialog and `RUSTKEYBASE_TEST_SAVE_PATH` the save dialog.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use iced::Task;
use iced::futures::StreamExt;
use iced::widget::{image, operation};

use super::*;

pub const CAPTION_ID: &str = "attach-caption";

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
        dest: PathBuf,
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
}

/// All attachment state of a session.
#[derive(Debug, Default)]
pub struct Files {
    pub previews: HashMap<(ConvId, MsgId), Preview>,
    pub downloads: HashMap<(ConvId, MsgId), Download>,
    pub uploads: HashMap<ConvId, Vec<Upload>>,
    pub dialog: Option<Dialog>,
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
    Caption(String),
    /// Send this file and go to the next (or close after the last).
    Next,
    SendAll,
    Cancel,
    Download(MsgId),
    SaveAs(MsgId),
    SaveTo(ConvId, MsgId, Option<PathBuf>),
    CancelDownload(ConvId, MsgId),
    DismissDownload(ConvId, MsgId),
    OpenFile(PathBuf),
    ShowInFolder(PathBuf),
    CancelUpload(ConvId, OutboxId),
    RetryUpload(ConvId, OutboxId),
}

#[derive(Debug, Clone)]
pub enum AttachData {
    Preview(ConvId, MsgId, Res<Image>),
    Download(ConvId, MsgId, Transfer<u64>),
    Upload(ConvId, OutboxId, Box<Transfer<ChatMessage>>),
}

fn wrap(m: AttachMsg) -> Msg {
    Msg::Attach(m)
}

/// A filename from a message, safe to create in a directory: no directories, no hidden
/// or empty names.
pub fn safe_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = base.chars().filter(|c| !c.is_control()).collect();
    let clean = clean.trim().trim_start_matches('.').to_string();
    if clean.is_empty() {
        "attachment".into()
    } else {
        clean
    }
}

/// `dir/name`, or `dir/stem (n).ext` if that exists.
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let p = Path::new(name);
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    (1..10_000)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .unwrap_or(first)
}

fn downloads_dir() -> PathBuf {
    dirs::download_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Native "open file(s)" dialog (or the test override).
fn pick_files() -> Task<Msg> {
    if let Some(v) = std::env::var_os("RUSTKEYBASE_TEST_PICK_FILE") {
        let paths: Vec<PathBuf> = std::env::split_paths(&v).collect();
        return Task::done(wrap(AttachMsg::Picked(paths)));
    }
    Task::perform(
        rfd::AsyncFileDialog::new()
            .set_title("Attach files")
            .pick_files(),
        |files| {
            wrap(AttachMsg::Picked(
                files
                    .unwrap_or_default()
                    .iter()
                    .map(|f| f.path().to_path_buf())
                    .collect(),
            ))
        },
    )
}

/// Native "save as" dialog (or the test override).
fn pick_save(conv: ConvId, id: MsgId, name: String) -> Task<Msg> {
    if let Some(p) = std::env::var_os("RUSTKEYBASE_TEST_SAVE_PATH") {
        return Task::done(wrap(AttachMsg::SaveTo(conv, id, Some(PathBuf::from(p)))));
    }
    let dialog = rfd::AsyncFileDialog::new()
        .set_title("Save attachment")
        .set_directory(downloads_dir())
        .set_file_name(name);
    Task::perform(dialog.save_file(), move |f| {
        wrap(AttachMsg::SaveTo(
            conv.clone(),
            id,
            f.map(|f| f.path().to_path_buf()),
        ))
    })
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
        let Some(msgs) = self.threads.get(&conv).and_then(|t| t.msgs.data.as_ref()) else {
            return Task::none();
        };
        let want: Vec<MsgId> = msgs
            .iter()
            .filter(|m| matches!(&m.body, Body::Attachment(a) if a.ready && a.preview.is_some()))
            .map(|m| m.id)
            .filter(|id| !self.files.previews.contains_key(&(conv.clone(), *id)))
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

    fn start_download(&mut self, conv: ConvId, id: MsgId, dest: PathBuf) -> Task<Msg> {
        let total = self.attachment(&conv, id).map_or(0, |a| a.size);
        let s = self.backend.download(conv.clone(), id, dest.clone());
        let c = conv.clone();
        let (task, handle) = self.spawn_stream(s, move |t| AttachData::Download(c.clone(), id, t));
        if let Some(handle) = handle {
            self.files.downloads.insert(
                (conv, id),
                Download::Running {
                    done: 0,
                    total,
                    dest,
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
        let d = self.files.dialog.get_or_insert_with(|| Dialog {
            conv,
            files: vec![],
            index: 0,
            path: String::new(),
            error: None,
        });
        for p in paths {
            if p.is_file() {
                d.files.push((p, String::new()));
                d.error = None;
            } else {
                d.error = Some(format!("Not a file: {}", p.display()));
            }
        }
        operation::focus(CAPTION_ID)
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
                    self.files.dialog = Some(Dialog {
                        conv,
                        files: vec![],
                        index: 0,
                        path: String::new(),
                        error: None,
                    });
                }
                return pick_files();
            }
            AttachMsg::Browse => return pick_files(),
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
                    self.files.downloads.insert(
                        (conv, id),
                        Download::Failed(format!("{}: {e}", dir.display())),
                    );
                    return Task::none();
                }
                let dest = unique_path(&dir, &safe_filename(&a.filename));
                return self.start_download(conv, id, dest);
            }
            AttachMsg::SaveAs(id) => {
                let Some(conv) = self.selected.clone() else {
                    return Task::none();
                };
                let Some(a) = self.attachment(&conv, id) else {
                    return Task::none();
                };
                let name = safe_filename(&a.filename);
                return pick_save(conv, id, name);
            }
            AttachMsg::SaveTo(conv, id, Some(dest)) => return self.start_download(conv, id, dest),
            AttachMsg::SaveTo(_, _, None) => {}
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
            AttachMsg::OpenFile(p) => {
                std::thread::spawn(move || {
                    let _ = open::that_detached(p);
                });
            }
            AttachMsg::ShowInFolder(p) => {
                if let Some(dir) = p.parent().map(Path::to_path_buf) {
                    std::thread::spawn(move || {
                        let _ = open::that_detached(dir);
                    });
                }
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

    pub(super) fn on_attach_data(&mut self, d: AttachData) -> Task<Msg> {
        match d {
            AttachData::Preview(conv, id, r) => {
                let p = match r {
                    Ok(img) => Preview::Ready(
                        image::Handle::from_rgba(img.width, img.height, img.rgba),
                        img.width,
                        img.height,
                    ),
                    Err(_) => Preview::Failed,
                };
                self.files.previews.insert((conv, id), p);
            }
            AttachData::Download(conv, id, t) => {
                let key = (conv, id);
                let Some(Download::Running {
                    done, total, dest, ..
                }) = self.files.downloads.get_mut(&key)
                else {
                    return Task::none();
                };
                match t {
                    Transfer::Progress(d, t) => (*done, *total) = (d, t),
                    Transfer::Done(Ok(_)) => {
                        let dest = dest.clone();
                        self.files.downloads.insert(key, Download::Saved(dest));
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
    }
}
