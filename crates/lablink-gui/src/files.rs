//! Native Files workspace. Only bounded messages and snapshots cross into UI.
use crate::icons::Icon;
use crate::kit;
use crate::theme::{medium, pal};
use crate::view::Level;
use eframe::egui::{self, RichText};
use lablink_files::{
    preferences::Preferences,
    transfer::ItemResult,
    worker::{BrowseCmd, Event, Handle, Worker},
    ConflictAction, Direction, Entry, Job, Kind, Listing, Side,
};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{
        mpsc::{self, Receiver, SyncSender},
        Arc,
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Name,
    Type,
    Size,
    Modified,
}
struct Browser {
    path: String,
    edit_path: String,
    entries: Vec<Entry>,
    selected: BTreeSet<String>,
    anchor: Option<usize>,
    history: Vec<String>,
    generation: u64,
    loading: bool,
    ready: bool,
    error: Option<String>,
    sort: Sort,
    descending: bool,
    show_location: bool,
}
impl Default for Browser {
    fn default() -> Self {
        Self {
            path: String::new(),
            edit_path: String::new(),
            entries: Vec::new(),
            selected: BTreeSet::new(),
            anchor: None,
            history: Vec::new(),
            generation: 0,
            loading: false,
            ready: false,
            error: None,
            sort: Sort::Name,
            descending: false,
            show_location: false,
        }
    }
}
impl Browser {
    fn sorted(&self) -> Vec<&Entry> {
        let mut entries: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| !lablink_files::fs::is_staging_name(&entry.name))
            .collect();
        entries.sort_by(|a, b| {
            let folders = (a.kind != Kind::Directory).cmp(&(b.kind != Kind::Directory));
            let order = match self.sort {
                Sort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                Sort::Type => a.kind.cmp(&b.kind),
                Sort::Size => a.size.cmp(&b.size),
                Sort::Modified => a.modified.cmp(&b.modified),
            }
            .then_with(|| a.name.cmp(&b.name));
            folders.then(if self.descending {
                order.reverse()
            } else {
                order
            })
        });
        entries
    }
}
#[derive(Clone)]
struct Drag {
    side: Side,
    device: String,
    path: String,
    names: Vec<String>,
}
struct TransferRow {
    job: Job,
    handle: Handle,
    result: Option<std::result::Result<(), String>>,
}
struct Conflict {
    id: u64,
    path: String,
    kind: Kind,
    reply: lablink_files::worker::ConflictReply,
}
struct EditDialog {
    focus: bool,
    side: Side,
    old: Option<String>,
    name: String,
}
enum DialogRequest {
    BrowseLocal,
    UploadFiles,
    UploadFolder,
    Download(Vec<String>),
}
impl DialogRequest {
    fn title(&self) -> &'static str {
        match self {
            Self::UploadFiles => "Choose files to upload",
            Self::UploadFolder => "Choose folder to upload recursively",
            Self::BrowseLocal => "Open local folder",
            Self::Download(_) => "Choose download destination",
        }
    }
}
/// Ask for one folder; `then` gets it on another thread, if one was chosen.
#[cfg(target_os = "macos")]
pub fn pick_folder(title: &str, then: impl FnOnce(PathBuf) + Send + 'static) {
    let home = lablink_core::paths::home();
    let picked = sheet(title, false, &home.to_string_lossy());
    std::thread::spawn(move || wait_for(picked).pop().map(then));
}
/// Open the system's panel as a sheet of the window. Main thread only.
#[cfg(target_os = "macos")]
fn sheet(
    title: &str,
    many: bool,
    local: &str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<PathBuf>> + Send>> {
    // The panel's title is not drawn on a sheet; its message is.
    let dialog = rfd::AsyncFileDialog::new()
        .set_directory(local)
        .set_title(title);
    let paths = |all: Vec<rfd::FileHandle>| all.iter().map(|f| f.path().to_path_buf()).collect();
    if many {
        let picked = dialog.pick_files();
        Box::pin(async move { paths(picked.await.unwrap_or_default()) })
    } else {
        let picked = dialog.pick_folder();
        Box::pin(async move { paths(picked.await.into_iter().collect()) })
    }
}
/// Wait for `future` on this (not the UI) thread.
#[cfg(target_os = "macos")]
fn wait_for<T>(mut future: std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>) -> T {
    use std::task::{Context, Poll, Wake, Waker};
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(std::sync::Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
        std::thread::park();
    }
}
struct DesktopDrop {
    device: String,
    remote: String,
    paths: Vec<PathBuf>,
}
struct DialogResult {
    device: String,
    remote: String,
    request: DialogRequest,
    paths: Vec<PathBuf>,
}
#[derive(Clone, Copy)]
struct Availability {
    daemon: bool,
    transfers: bool,
}
enum Action {
    Navigate(Side, String, bool),
    Back(Side),
    Favorite(Side),
    Edit(Side, Option<String>),
    Transfer(Side),
    Dialog(DialogRequest),
}

pub struct Files {
    worker: Worker,
    events: Receiver<Event>,
    device: Option<String>,
    local: Browser,
    remote: Browser,
    preferences: Preferences,
    preferences_loaded: bool,
    preferences_dirty: bool,
    queue: Vec<TransferRow>,
    next_id: u64,
    conflicts: Vec<Conflict>,
    edit: Option<EditDialog>,
    notice: Option<String>,
    dialog_tx: SyncSender<DialogResult>,
    dialogs: Receiver<DialogResult>,
    dialog_busy: bool,
    daemon_available: bool,
    desktop_drop: Option<DesktopDrop>,
    details_request: Option<String>,
}
impl Files {
    pub fn new(socket: PathBuf, ctx: egui::Context) -> Self {
        let repaint = {
            let ctx = ctx.clone();
            Arc::new(move || ctx.request_repaint()) as Arc<dyn Fn() + Send + Sync>
        };
        let (worker, events) = Worker::spawn(socket, repaint);
        let (dialog_tx, dialogs) = mpsc::sync_channel(2);
        let _ = worker.browse(BrowseCmd::LoadPreferences);
        Self {
            worker,
            events,
            device: None,
            local: Browser::default(),
            remote: Browser::default(),
            preferences: Preferences::default(),
            preferences_loaded: false,
            preferences_dirty: false,
            queue: Vec::new(),
            next_id: 1,
            conflicts: Vec::new(),
            edit: None,
            notice: None,
            dialog_tx,
            dialogs,
            dialog_busy: false,
            daemon_available: false,
            desktop_drop: None,
            details_request: None,
        }
    }
    pub fn selected_device(&self) -> Option<&str> {
        self.device.as_deref()
    }
    pub fn take_details_request(&mut self) -> Option<String> {
        self.details_request.take()
    }
    pub fn appearance(&self) -> &str {
        if self.preferences.appearance.is_empty() {
            "True Black"
        } else {
            &self.preferences.appearance
        }
    }
    pub fn set_appearance(&mut self, appearance: String) {
        self.preferences.appearance = appearance;
        self.preferences_dirty = true;
    }
    /// The first-launch setup was finished or skipped: not again by itself.
    pub fn set_onboarding_seen(&mut self) {
        if !self.preferences.onboarding_seen {
            self.preferences.onboarding_seen = true;
            self.preferences_dirty = true;
        }
    }
    /// Whether the user turned the ROS workspace on or off.
    pub fn ros_workspace(&self) -> Option<bool> {
        self.preferences.ros_workspace
    }
    pub fn set_ros_workspace(&mut self, on: bool) {
        self.preferences.ros_workspace = Some(on);
        self.preferences_dirty = true;
    }
    pub fn open(&mut self, device: String) {
        if self.device.as_ref() == Some(&device) && self.local.ready && self.remote.ready {
            return;
        }
        self.device = Some(device.clone());
        self.local = Browser {
            generation: self.local.generation + 1,
            ..Browser::default()
        };
        self.remote = Browser {
            generation: self.remote.generation + 1,
            ..Browser::default()
        };
        self.edit = None;
        let locations = self
            .preferences
            .devices
            .get(&device)
            .cloned()
            .unwrap_or_default();
        self.navigate(
            Side::Local,
            locations.local.unwrap_or_else(local_home),
            false,
        );
        self.navigate(
            Side::Remote,
            locations.remote.unwrap_or_else(|| ".".into()),
            false,
        );
    }
    fn browser(&self, side: Side) -> &Browser {
        if side == Side::Local {
            &self.local
        } else {
            &self.remote
        }
    }
    fn browser_mut(&mut self, side: Side) -> &mut Browser {
        if side == Side::Local {
            &mut self.local
        } else {
            &mut self.remote
        }
    }
    fn navigate(&mut self, side: Side, path: String, history: bool) {
        let Some(device) = self.device.clone() else {
            return;
        };
        // An edit must never follow navigation into another directory.
        if self.edit.as_ref().is_some_and(|edit| edit.side == side) {
            self.edit = None;
            self.notice = Some("Folder navigation cancelled the pending edit. Open it again in the destination folder.".into());
        }
        let browser = self.browser_mut(side);
        if history && browser.ready && browser.path != path {
            browser.history.push(browser.path.clone());
        }
        browser.generation += 1;
        browser.loading = true;
        browser.ready = false;
        browser.error = None;
        let generation = browser.generation;
        if let Err(e) = self.worker.browse(BrowseCmd::List {
            generation,
            device,
            side,
            path,
        }) {
            let browser = self.browser_mut(side);
            browser.loading = false;
            browser.error = Some(e.to_string());
        }
    }
    pub fn drain(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Listed {
                    generation,
                    device,
                    side,
                    result,
                } => {
                    if self.device.as_ref() != Some(&device)
                        || self.browser(side).generation != generation
                    {
                        continue;
                    }
                    let browser = self.browser_mut(side);
                    browser.loading = false;
                    match result {
                        Ok(Listing { path, entries }) => {
                            // The same folder read again, as after every
                            // transfer: what was selected meanwhile stays.
                            if browser.path == path {
                                browser
                                    .selected
                                    .retain(|name| entries.iter().any(|e| e.name == *name));
                            } else {
                                browser.selected.clear();
                            }
                            browser.edit_path = path.clone();
                            browser.path = path.clone();
                            browser.entries = entries;
                            browser.anchor = None;
                            browser.ready = true;
                            browser.error = None;
                            let locations = self.preferences.devices.entry(device).or_default();
                            if side == Side::Local {
                                locations.local = Some(path);
                            } else {
                                locations.remote = Some(path);
                            }
                            self.preferences_dirty = true;
                        }
                        Err(error) => {
                            browser.error = Some(error);
                            browser.ready = false;
                        }
                    }
                }
                Event::Preferences(result) => {
                    self.preferences_loaded = true;
                    match result {
                        Ok(preferences) => {
                            // A setup skipped before the file was read stays skipped.
                            let seen = self.preferences.onboarding_seen;
                            self.preferences = preferences;
                            self.preferences.onboarding_seen |= seen;
                            if let Some(device) = self.device.clone() {
                                self.open(device);
                            }
                        }
                        Err(e) => self.notice = Some(e),
                    }
                }
                Event::PreferencesSaved(result) => {
                    if let Err(e) = result {
                        self.notice = Some(e);
                    }
                }
                Event::Conflict {
                    id,
                    path,
                    kind,
                    reply,
                } => self.conflicts.push(Conflict {
                    id,
                    path,
                    kind,
                    reply,
                }),
                Event::Finished { id, result } => {
                    if let Some(row) = self.queue.iter_mut().find(|row| row.job.id == id) {
                        row.result = Some(result.map(|_| ()));
                    }
                    self.conflicts.retain(|c| c.id != id);
                    // Only the displayed device is refreshed; transfers keep their captured device.
                    if self.queue.iter().any(|row| {
                        row.job.id == id && self.device.as_ref() == Some(&row.job.device)
                    }) {
                        self.navigate(Side::Local, self.local.path.clone(), false);
                        self.navigate(Side::Remote, self.remote.path.clone(), false);
                    }
                }
            }
        }
        while let Ok(dialog) = self.dialogs.try_recv() {
            self.dialog_busy = false;
            match dialog.request {
                DialogRequest::BrowseLocal => {
                    if self.device.as_ref() == Some(&dialog.device) {
                        if let Some(path) = dialog.paths.first() {
                            if let Some(path) = path.to_str() {
                                self.navigate(Side::Local, path.to_owned(), true);
                            } else {
                                self.notice = Some("Non-UTF-8 paths are unsupported".into());
                            }
                        }
                    }
                }
                DialogRequest::UploadFiles | DialogRequest::UploadFolder => {
                    for path in dialog.paths {
                        self.enqueue(
                            dialog.device.clone(),
                            Direction::Upload,
                            path,
                            dialog.remote.clone(),
                        );
                    }
                }
                DialogRequest::Download(paths) => {
                    if let Some(local) = dialog.paths.first() {
                        for path in paths {
                            self.enqueue(
                                dialog.device.clone(),
                                Direction::Download,
                                local.clone(),
                                path,
                            );
                        }
                    }
                }
            }
        }
        if self.preferences_dirty && self.preferences_loaded {
            match self
                .worker
                .browse(BrowseCmd::SavePreferences(self.preferences.clone()))
            {
                Ok(()) => self.preferences_dirty = false,
                Err(e) => self.notice = Some(e.to_string()),
            }
        }
    }
    fn enqueue(&mut self, device: String, direction: Direction, local: PathBuf, remote: String) {
        if self.queue.len() >= 512 {
            self.notice =
                Some("Clear completed transfers before adding more (512-row limit)".into());
            return;
        }
        let job = Job {
            id: self.next_id,
            device,
            direction,
            local,
            remote,
        };
        match self.worker.enqueue(job.clone()) {
            Ok(handle) => {
                self.next_id += 1;
                self.queue.push(TransferRow {
                    job,
                    handle,
                    result: None,
                });
            }
            Err(e) => self.notice = Some(e.to_string()),
        }
    }
    fn transfers_ready(&self) -> bool {
        self.daemon_available && self.local.ready && self.remote.ready
    }
    fn transfer_selected(&mut self, side: Side) {
        if !self.transfers_ready() {
            return;
        }
        let Some(device) = self.device.clone() else {
            return;
        };
        let names: Vec<_> = self.browser(side).selected.iter().cloned().collect();
        for name in names {
            if side == Side::Local {
                self.enqueue(
                    device.clone(),
                    Direction::Upload,
                    PathBuf::from(&self.local.path).join(name),
                    self.remote.path.clone(),
                );
            } else if let Ok(remote) = lablink_files::remote_join(&self.remote.path, &name) {
                self.enqueue(
                    device.clone(),
                    Direction::Download,
                    PathBuf::from(&self.local.path),
                    remote,
                );
            }
        }
    }
    fn start_dialog(&mut self, request: DialogRequest, ctx: &egui::Context) {
        if self.dialog_busy {
            return;
        }
        let Some(device) = self.device.clone() else {
            return;
        };
        self.dialog_busy = true;
        let (local, remote, tx, ctx) = (
            self.local.path.clone(),
            self.remote.path.clone(),
            self.dialog_tx.clone(),
            ctx.clone(),
        );
        let title = request.title();
        let many = matches!(request, DialogRequest::UploadFiles);
        let send = move |paths| {
            let _ = tx.send(DialogResult {
                device,
                remote,
                request,
                paths,
            });
            ctx.request_repaint();
        };
        // macOS panels belong to the main thread: the sheet is opened from
        // here (without blocking it) and only its answer is awaited aside.
        #[cfg(target_os = "macos")]
        {
            let answer = sheet(title, many, &local);
            std::thread::spawn(move || send(wait_for(answer)));
        }
        #[cfg(not(target_os = "macos"))]
        std::thread::spawn(move || {
            let dialog = rfd::FileDialog::new()
                .set_directory(&local)
                .set_title(title);
            let paths = if many {
                dialog.pick_files().unwrap_or_default()
            } else {
                dialog.pick_folder().into_iter().collect()
            };
            send(paths);
        });
    }
    /// `devices`: reference and shown name of each device files can be
    /// copied to. `warning`: why the daemon cannot serve files.
    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        devices: &[(String, String)],
        daemon_available: bool,
        warning: Option<&str>,
    ) {
        let gutter = if ui.available_width() < 640.0 { 16 } else { 28 };
        egui::ScrollArea::vertical()
            .id_salt("files-workspace")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let height = ui.clip_rect().height();
                egui::Frame::new()
                    .inner_margin(egui::Margin {
                        left: gutter,
                        right: gutter,
                        top: 28,
                        bottom: 24,
                    })
                    .show(ui, |ui| {
                        self.workspace(ui, devices, daemon_available, warning, height)
                    });
            });
    }
    fn workspace(
        &mut self,
        ui: &mut egui::Ui,
        devices: &[(String, String)],
        daemon_available: bool,
        warning: Option<&str>,
        window: f32,
    ) {
        self.daemon_available = daemon_available;
        let ctx = ui.ctx().clone();
        let name_of = |id: &str| {
            devices
                .iter()
                .find(|d| d.0 == id)
                .map_or(id.to_string(), |d| d.1.clone())
        };
        kit::header(ui, "Files", "Select and transfer, or drag across.", |ui| {
            let mut device = self.device.clone().unwrap_or_default();
            kit::combo_name(
                kit::combo("files-device")
                    .selected_text(if device.is_empty() {
                        "Choose a device".to_string()
                    } else {
                        name_of(&device)
                    })
                    .width(180.0)
                    .show_ui(ui, |ui| {
                        for (id, name) in devices {
                            let twice = devices.iter().filter(|d| d.1 == *name).count() > 1;
                            let text = if twice {
                                format!("{name} ({id})")
                            } else {
                                name.clone()
                            };
                            ui.selectable_value(&mut device, id.clone(), text);
                        }
                    }),
                "Device for files",
            );
            if !device.is_empty() && self.device.as_ref() != Some(&device) {
                self.open(device);
            }
            if self.device.is_some()
                && kit::icon_button(ui, Icon::Info, "Open the device's page").clicked()
            {
                self.details_request = self.device.clone();
            }
            if self.dialog_busy {
                ui.spinner();
            }
        });
        if let Some(notice) = self.notice.clone() {
            if kit::notice(ui, Level::Warn, &notice, true) {
                self.notice = None;
            }
        }
        if let Some(w) = warning {
            let msg = format!(
                "The LabLink service cannot copy files yet. Restart it from Settings.{}{w}",
                crate::view::DETAILS
            );
            kit::notice(ui, Level::Warn, &msg, false);
        } else if self.device.is_some() && !daemon_available {
            kit::notice(
                ui,
                Level::Warn,
                "This device is not available for file transfer. It must be trusted and at the site you are at.",
                false,
            );
        }
        if self.device.is_none() {
            if devices.is_empty() {
                kit::empty(
                    ui,
                    Icon::Folder,
                    "No device to copy files to",
                    "Files needs a device whose identity you verified, at the site you are at.",
                    |_| {},
                );
                return;
            }
            let mut open = None;
            for (id, name) in devices {
                let r = kit::card_button(
                    ui,
                    ("files-open", id),
                    &format!("Open files of {name}"),
                    |ui| {
                        kit::row_head(ui, Icon::Folder, name, id, |ui| {
                            let c = pal(ui).muted;
                            kit::glyph(ui, Icon::ChevronRight, 16.0, c);
                        });
                    },
                );
                if r.clicked() {
                    open = Some(id.clone());
                }
            }
            if let Some(id) = open {
                self.open(id);
            }
            return;
        }
        let device = self.device.clone().unwrap();
        let shown = name_of(&device);
        let locations = self
            .preferences
            .devices
            .get(&device)
            .cloned()
            .unwrap_or_default();
        let mut actions = Vec::new();
        let used = ui.min_rect().height();
        let pane_height =
            (window - used - if self.queue.is_empty() { 96.0 } else { 290.0 }).clamp(280.0, 720.0);
        let availability = Availability {
            daemon: daemon_available,
            transfers: self.transfers_ready(),
        };
        let internal_drop_allowed = self.edit.is_none()
            && self.conflicts.is_empty()
            && self.desktop_drop.is_none()
            && !self.dialog_busy;
        ui.columns(2, |columns| {
            for (index, side) in [(0, Side::Local), (1, Side::Remote)] {
                let favorites = if side == Side::Local {
                    &locations.local_favorites
                } else {
                    &locations.remote_favorites
                };
                let browser = self.browser_mut(side);
                let p = pal(&columns[index]);
                let response = egui::Frame::new()
                    .fill(p.panel)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .corner_radius(crate::theme::RADIUS)
                    .inner_margin(14)
                    .show(&mut columns[index], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.set_height(pane_height);
                        browser_ui(
                            ui,
                            browser,
                            side,
                            (&device, &shown),
                            favorites,
                            availability,
                            &mut actions,
                        );
                    })
                    .response;
                let internal = egui::DragAndDrop::payload::<Drag>(&ctx)
                    .is_some_and(|drag| drag.side != side && drag.device == device);
                let external =
                    side == Side::Remote && ctx.input(|i| !i.raw.hovered_files.is_empty());
                let hovered = ctx.input(|i| {
                    i.pointer
                        .hover_pos()
                        .is_some_and(|p| response.rect.contains(p))
                });
                if internal && hovered || external {
                    let valid = self.transfers_ready();
                    let color = if valid { p.text } else { p.warn };
                    columns[index].painter().rect_stroke(
                        response.rect,
                        crate::theme::RADIUS,
                        egui::Stroke::new(2.0, color),
                        egui::StrokeKind::Inside,
                    );
                    let label = if !valid {
                        "Not available"
                    } else if external {
                        "Drop to upload"
                    } else if side == Side::Remote {
                        "Release to upload here"
                    } else {
                        "Release to download here"
                    };
                    columns[index].painter().text(
                        response.rect.center_bottom() - egui::vec2(0.0, 16.0),
                        egui::Align2::CENTER_BOTTOM,
                        label,
                        medium(14.0),
                        color,
                    );
                }
                if internal_drop_allowed
                    && daemon_available
                    && self.local.ready
                    && self.remote.ready
                {
                    let released_here = ctx.input(|i| {
                        i.events
                            .iter()
                            .rev()
                            .find_map(|event| {
                                if let egui::Event::PointerButton {
                                    pos,
                                    button: egui::PointerButton::Primary,
                                    pressed: false,
                                    ..
                                } = event
                                {
                                    Some(
                                        response
                                            .rect
                                            .intersect(columns[index].clip_rect())
                                            .contains(*pos),
                                    )
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(false)
                    });
                    // Use the release event position. A later mouse move in the
                    // same frame must not redirect or discard a deliberate drop.
                    if let Some(drag) = released_here
                        .then(|| egui::DragAndDrop::take_payload::<Drag>(&ctx))
                        .flatten()
                    {
                        if drag.side != side && drag.device == device {
                            for name in &drag.names {
                                if side == Side::Remote {
                                    self.enqueue(
                                        device.clone(),
                                        Direction::Upload,
                                        PathBuf::from(&drag.path).join(name),
                                        self.remote.path.clone(),
                                    );
                                } else if let Ok(path) =
                                    lablink_files::remote_join(&drag.path, name)
                                {
                                    self.enqueue(
                                        device.clone(),
                                        Direction::Download,
                                        PathBuf::from(&self.local.path),
                                        path,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        });
        // Winit X11 does not expose XDND coordinates. Never route desktop
        // drops using a stale mouse position; capture and confirm the destination.
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() {
            if self.transfers_ready() && self.desktop_drop.is_none() && dropped.len() <= 128 {
                self.desktop_drop = Some(DesktopDrop {
                    device: device.clone(),
                    remote: self.remote.path.clone(),
                    paths: dropped
                        .iter()
                        .map(|file| file.path().to_path_buf())
                        .collect(),
                });
            } else {
                self.notice = Some("Desktop drop unavailable. Select a connected device and ready destination; drop at most 128 items at a time.".into());
            }
        }
        for action in actions {
            match action {
                Action::Navigate(side, path, history) => self.navigate(side, path, history),
                Action::Back(side) => {
                    if let Some(path) = self.browser_mut(side).history.pop() {
                        self.navigate(side, path, false);
                    }
                }
                Action::Favorite(side) => {
                    let path = self.browser(side).path.clone();
                    let locations = self.preferences.devices.entry(device.clone()).or_default();
                    let favorites = if side == Side::Local {
                        &mut locations.local_favorites
                    } else {
                        &mut locations.remote_favorites
                    };
                    if favorites.contains(&path) {
                        favorites.retain(|p| p != &path);
                    } else if favorites.len() < 64 {
                        favorites.push(path);
                    }
                    self.preferences_dirty = true;
                }
                Action::Edit(side, old) => {
                    self.edit = Some(EditDialog {
                        focus: true,
                        side,
                        name: old.clone().unwrap_or_default(),
                        old,
                    })
                }
                Action::Transfer(side) => self.transfer_selected(side),
                Action::Dialog(request) => self.start_dialog(request, &ctx),
            }
        }
        ui.add_space(8.0);
        self.queue_ui(ui);
        self.edit_ui(&ctx);
        self.conflict_ui(&ctx);
        if self.conflicts.is_empty() {
            self.desktop_drop_ui(&ctx);
        }
        if self.queue.iter().any(|row| row.result.is_none()) {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
    fn desktop_drop_ui(&mut self, ctx: &egui::Context) {
        let Some(drop) = &self.desktop_drop else {
            return;
        };
        let mut confirm = false;
        let mut cancel = false;
        let m = kit::modal(ctx, "desktop-drop", 460.0, |ui| {
            kit::modal_title(
                ui,
                &match drop.paths.len() {
                    1 => "Upload this item?".to_string(),
                    n => format!("Upload {n} items?"),
                },
                "Folders include everything in them. LabLink asks before it touches a file that exists.",
            );
            kit::fact_text(ui, "To", &drop.device);
            kit::fact_mono(ui, "Folder", &drop.remote);
            for path in drop.paths.iter().take(5) {
                kit::bullet(ui, path.file_name().unwrap_or_default().to_string_lossy());
            }
            if drop.paths.len() > 5 {
                kit::small(ui, format!("and {} more", drop.paths.len() - 5));
            }
            kit::modal_actions(ui, |ui| {
                confirm = ui.add(kit::primary("Upload")).clicked();
                cancel = ui.add(kit::button("Cancel")).clicked();
            });
        });
        cancel |= m.should_close();
        if confirm {
            if let Some(drop) = self.desktop_drop.take() {
                for path in drop.paths {
                    self.enqueue(
                        drop.device.clone(),
                        Direction::Upload,
                        path,
                        drop.remote.clone(),
                    );
                }
            }
        } else if cancel {
            self.desktop_drop = None;
        }
    }
    fn queue_ui(&mut self, ui: &mut egui::Ui) {
        if self.queue.is_empty() {
            return;
        }
        let mut retries = Vec::new();
        let running = self.queue.iter().filter(|r| r.result.is_none()).count();
        kit::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(kit::title("Transfers"));
                let c = pal(ui).muted;
                ui.label(
                    RichText::new(match running {
                        0 => "All finished".to_string(),
                        n => format!("{n} running"),
                    })
                    .color(c),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if running < self.queue.len()
                        && ui.add(kit::ghost("Clear finished").small()).clicked()
                    {
                        self.queue.retain(|row| row.result.is_none());
                    }
                    if running > 0 && ui.add(kit::ghost("Cancel all").small()).clicked() {
                        for row in &self.queue {
                            if row.result.is_none() {
                                row.handle.cancel.cancel();
                            }
                        }
                    }
                });
            });
            for row in self.queue.iter().rev() {
                kit::divider(ui);
                transfer_row(ui, row, &mut retries);
            }
        });
        for job in retries {
            self.enqueue(job.device, job.direction, job.local, job.remote);
        }
    }
    fn edit_ui(&mut self, ctx: &egui::Context) {
        let Some(mut edit) = self.edit.take() else {
            return;
        };
        let mut close = false;
        let mut submit = false;
        let m = kit::modal(ctx, "files-edit", 400.0, |ui| {
            kit::modal_title(
                ui,
                if edit.old.is_some() {
                    "Rename"
                } else {
                    "New folder"
                },
                if edit.side == Side::Local {
                    "On this computer"
                } else {
                    "On the device"
                },
            );
            let input = kit::field(ui, "Name", &mut edit.name, "");
            if edit.focus && ui.is_visible() && !ui.is_sizing_pass() {
                if input.has_focus() {
                    edit.focus = false;
                } else {
                    input.request_focus();
                    ui.ctx().request_repaint();
                }
            }
            let valid = lablink_files::validate_name(&edit.name).is_ok();
            if !valid && !edit.name.is_empty() {
                kit::status_line(
                    ui,
                    Level::Bad,
                    "A name cannot contain slashes or be . or ..",
                );
            }
            kit::modal_actions(ui, |ui| {
                submit = ui.add_enabled(valid, kit::primary("Save")).clicked()
                    || (valid
                        && input.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                close = ui.add(kit::button("Cancel")).clicked();
            });
        });
        close |= m.should_close() && !submit;
        if submit {
            let device = self.device.clone().unwrap();
            let browser = self.browser_mut(edit.side);
            browser.generation += 1;
            browser.loading = true;
            browser.ready = false;
            let cmd = if let Some(old) = edit.old {
                BrowseCmd::Rename {
                    generation: browser.generation,
                    device,
                    side: edit.side,
                    path: browser.path.clone(),
                    old,
                    new: edit.name,
                }
            } else {
                BrowseCmd::Mkdir {
                    generation: browser.generation,
                    device,
                    side: edit.side,
                    path: browser.path.clone(),
                    name: edit.name,
                }
            };
            if let Err(e) = self.worker.browse(cmd) {
                let browser = self.browser_mut(edit.side);
                browser.loading = false;
                browser.error = Some(e.to_string());
            }
        } else if !close {
            self.edit = Some(edit);
        }
    }
    fn conflict_ui(&mut self, ctx: &egui::Context) {
        let Some(conflict) = self.conflicts.first() else {
            return;
        };
        let mut choice = None;
        kit::modal(ctx, "files-conflict", 480.0, |ui| {
            let folder = conflict.kind == Kind::Directory;
            kit::modal_title(
                ui,
                if folder {
                    "This folder already exists"
                } else {
                    "This file already exists"
                },
                if folder {
                    "Merging keeps both folders. LabLink asks again for each file that exists."
                } else {
                    "LabLink does not overwrite files, because it could not do so safely. Skip it or keep both."
                },
            );
            kit::code_block(ui, &conflict.path);
            if let Some(row) = self.queue.iter().find(|row| row.job.id == conflict.id) {
                kit::small(
                    ui,
                    if row.job.direction == Direction::Upload {
                        format!("Uploading to {}", row.job.device)
                    } else {
                        format!("Downloading from {}", row.job.device)
                    },
                );
            }
            kit::modal_actions(ui, |ui| {
                if folder {
                    if ui.add(kit::primary("Merge folders")).clicked() {
                        choice = Some(ConflictAction::Replace);
                    }
                    if ui.add(kit::button("Keep both")).clicked() {
                        choice = Some(ConflictAction::KeepBoth);
                    }
                } else if ui.add(kit::primary("Keep both")).clicked() {
                    choice = Some(ConflictAction::KeepBoth);
                }
                if ui.add(kit::button("Skip")).clicked() {
                    choice = Some(ConflictAction::Skip);
                }
                if ui.add(kit::ghost("Cancel transfer")).clicked() {
                    if let Some(row) = self.queue.iter().find(|r| r.job.id == conflict.id) {
                        row.handle.cancel.cancel();
                    }
                }
            });
        });
        if let Some(choice) = choice {
            let conflict = self.conflicts.remove(0);
            let _ = conflict.reply.send(choice);
        }
    }
}

fn transfer_row(ui: &mut egui::Ui, row: &TransferRow, retries: &mut Vec<Job>) {
    let progress = row.handle.progress.lock().unwrap().clone();
    let upload = row.job.direction == Direction::Upload;
    let path = if upload {
        row.job.local.display().to_string()
    } else {
        row.job.remote.clone()
    };
    let name = path.rsplit('/').next().unwrap_or(&path).to_string();
    let (level, state) = match &row.result {
        None if row.handle.cancel.is_cancelled() => {
            (Level::Neutral, "Cancelling\u{2026}".to_string())
        }
        None => (Level::Neutral, progress.phase.clone()),
        Some(Ok(())) => (
            Level::Good,
            match progress.skipped {
                0 => "Done".to_string(),
                n => format!("Done, {n} skipped"),
            },
        ),
        Some(Err(e)) if e.starts_with("Transfer cancelled") => (Level::Neutral, "Cancelled".into()),
        Some(Err(_)) => (Level::Bad, "Failed".into()),
    };
    ui.horizontal(|ui| {
        let c = pal(ui).muted;
        kit::glyph(
            ui,
            if upload { Icon::Upload } else { Icon::Download },
            16.0,
            c,
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            match &row.result {
                None => {
                    if kit::icon_button(ui, Icon::Close, "Cancel this transfer").clicked() {
                        row.handle.cancel.cancel();
                    }
                }
                Some(Err(_)) if ui.add(kit::button("Retry").small()).clicked() => {
                    retries.push(row.job.clone());
                }
                _ => {}
            }
            kit::pill(ui, level, &state);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(RichText::new(&name).font(medium(14.0))).truncate())
                    .on_hover_text(&path);
            });
        });
    });
    if let Some(Err(e)) = &row.result {
        if level == Level::Bad {
            kit::small(ui, e);
        }
    }
    if row.result.is_none() {
        let fraction = if progress.total > 0 {
            (progress.bytes as f64 / progress.total as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        let p = pal(ui);
        ui.add(
            egui::ProgressBar::new(fraction)
                .desired_height(5.0)
                .fill(p.text)
                .corner_radius(3),
        )
        .widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::Role::ProgressIndicator,
                true,
                format!("{name}: {:.0} percent", fraction * 100.0),
            )
        });
        let mut line = format!(
            "{:.0}%  \u{b7}  {} of {}  \u{b7}  {}/s",
            fraction * 100.0,
            size_text(progress.bytes),
            size_text(progress.total),
            size_text(progress.bytes_per_second as u64)
        );
        if progress.files_total > 1 {
            line.push_str(&format!(
                "  \u{b7}  {} of {} files",
                progress.files_done, progress.files_total
            ));
        }
        if progress.bytes_per_second > 0.0 && progress.bytes < progress.total {
            let s = (progress.total - progress.bytes) as f64 / progress.bytes_per_second;
            line.push_str(&format!("  \u{b7}  about {s:.0} s left, then verification"));
        }
        kit::small(ui, line);
    }
    kit::disclosure(ui, ("transfer", row.job.id), "Details", false, |ui| {
        kit::fact_text(ui, "Device", &row.job.device);
        kit::fact_mono(ui, "From", &path);
        kit::fact_mono(
            ui,
            "To",
            if upload {
                row.job.remote.clone()
            } else {
                row.job.local.display().to_string()
            },
        );
        if let Some(current) = &progress.current {
            kit::fact_mono(ui, "Current file", current);
        }
        let items = row.handle.items.lock().unwrap();
        egui::ScrollArea::vertical()
            .id_salt(("item-results", row.job.id))
            .max_height(150.0)
            .show_rows(ui, 20.0, items.len(), |ui, range| {
                for ItemResult { path, result } in &items[range] {
                    ui.label(RichText::new(format!("{result}: {path}")).size(12.5));
                }
            });
    });
}

/// One side: `device` is its reference and its shown name.
fn browser_ui(
    ui: &mut egui::Ui,
    browser: &mut Browser,
    side: Side,
    device: (&str, &str),
    favorites: &[String],
    availability: Availability,
    actions: &mut Vec<Action>,
) {
    let local = side == Side::Local;
    let (device, shown) = device;
    let usable = browser.ready && (local || availability.daemon);
    let favorite = favorites.contains(&browser.path);
    ui.horizontal(|ui| {
        let c = pal(ui).muted;
        kit::glyph(ui, if local { Icon::Device } else { Icon::Chip }, 17.0, c);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            kit::more_menu(
                ui,
                if local {
                    "More actions here"
                } else {
                    "More actions on the device"
                },
                |ui| {
                    if ui
                        .add_enabled_ui(usable, |ui| {
                            kit::menu_item(ui, Icon::Plus, "New folder\u{2026}", usable)
                        })
                        .inner
                    {
                        actions.push(Action::Edit(side, None));
                    }
                    if local {
                        if kit::menu_item(
                            ui,
                            Icon::Pencil,
                            "Rename\u{2026}",
                            usable && browser.selected.len() == 1,
                        ) {
                            actions.push(Action::Edit(side, browser.selected.first().cloned()));
                        }
                        if kit::menu_item(ui, Icon::Folder, "Choose a folder\u{2026}", true) {
                            actions.push(Action::Dialog(DialogRequest::BrowseLocal));
                        }
                    } else {
                        if kit::menu_item(ui, Icon::Upload, "Upload files\u{2026}", usable) {
                            actions.push(Action::Dialog(DialogRequest::UploadFiles));
                        }
                        if kit::menu_item(ui, Icon::Upload, "Upload a folder\u{2026}", usable) {
                            actions.push(Action::Dialog(DialogRequest::UploadFolder));
                        }
                        if kit::menu_item(
                            ui,
                            Icon::Download,
                            "Download selected to\u{2026}",
                            usable && !browser.selected.is_empty(),
                        ) {
                            let paths = browser
                                .selected
                                .iter()
                                .filter_map(|n| lablink_files::remote_join(&browser.path, n).ok())
                                .collect();
                            actions.push(Action::Dialog(DialogRequest::Download(paths)));
                        }
                    }
                    if kit::menu_item(ui, Icon::Pencil, "Go to a path\u{2026}", true) {
                        browser.show_location = !browser.show_location;
                    }
                    if kit::menu_item(
                        ui,
                        Icon::Star,
                        if favorite {
                            "Remove from favorites"
                        } else {
                            "Add to favorites"
                        },
                        browser.ready,
                    ) {
                        actions.push(Action::Favorite(side));
                    }
                    if !favorites.is_empty() {
                        kit::divider(ui);
                    }
                    for path in favorites {
                        if kit::menu_item(ui, Icon::Folder, path, true) {
                            actions.push(Action::Navigate(side, path.clone(), true));
                        }
                    }
                },
            );
            if kit::icon_button(ui, Icon::Refresh, "Refresh").clicked() {
                actions.push(Action::Navigate(side, browser.path.clone(), false));
            }
            if kit::icon_button(ui, Icon::Home, "Home folder").clicked() {
                let home = if local { local_home() } else { ".".into() };
                actions.push(Action::Navigate(side, home, true));
            }
            if kit::icon_button(ui, Icon::Up, "Parent folder").clicked() {
                let path = PathBuf::from(&browser.path)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "/".into());
                actions.push(Action::Navigate(side, path, true));
            }
            ui.add_enabled_ui(!browser.history.is_empty(), |ui| {
                if kit::icon_button(ui, Icon::ChevronLeft, "Back").clicked() {
                    actions.push(Action::Back(side));
                }
            });
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::Label::new(kit::strong(if local { "This computer" } else { shown }))
                        .truncate(),
                );
            });
        });
    });
    if browser.show_location {
        ui.horizontal(|ui| {
            let w = ui.available_width() - 60.0;
            let r = kit::input(ui, &mut browser.edit_path, "Full path of a folder", w);
            r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::TextInput, true, "Path"));
            if ui.add(kit::button("Go").small()).clicked()
                || r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
            {
                actions.push(Action::Navigate(side, browser.edit_path.clone(), true));
            }
        });
    }
    egui::ScrollArea::horizontal()
        .id_salt(("breadcrumbs", side == Side::Remote))
        .stick_to_right(true)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                let crumb = |ui: &mut egui::Ui, text: &str| {
                    let c = pal(ui).muted;
                    ui.add(egui::Button::new(RichText::new(text).size(12.5).color(c)).frame(false))
                        .clicked()
                };
                if crumb(ui, "/") {
                    actions.push(Action::Navigate(side, "/".into(), true));
                }
                let mut prefix = String::new();
                for (i, name) in browser
                    .path
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .enumerate()
                {
                    prefix.push('/');
                    prefix.push_str(name);
                    if i > 0 {
                        let c = pal(ui).border_strong;
                        ui.label(RichText::new("/").size(12.5).color(c));
                    }
                    if crumb(ui, name) {
                        actions.push(Action::Navigate(side, prefix.clone(), true));
                    }
                }
            })
        });
    if let Some(error) = &browser.error {
        let lower = error.to_lowercase();
        let plain = if lower.contains("mismatch") {
            "Security stop: this device's identity changed. Review it on the device's page before you connect."
        } else if ["identity", "pinned", "unverified"]
            .iter()
            .any(|w| lower.contains(w))
        {
            "This device's identity is not verified yet. Verify it on the device's page first."
        } else if lower.contains("no such file") || lower.contains("no longer exists") {
            "This folder does not exist."
        } else {
            "This folder could not be opened."
        };
        kit::notice(
            ui,
            Level::Bad,
            &format!("{plain}{}{error}", crate::view::DETAILS),
            false,
        );
    }
    let compact = ui.available_width() < 510.0;
    let type_width = if ui.available_width() >= 500.0 {
        62.0
    } else {
        0.0
    };
    let date_width = if ui.available_width() < 280.0 {
        0.0
    } else if compact {
        90.0
    } else {
        128.0
    };
    let gaps = 1 + usize::from(type_width > 0.0) + usize::from(date_width > 0.0);
    let widths = [
        (ui.available_width()
            - type_width
            - 75.0
            - date_width
            - ui.spacing().item_spacing.x * gaps as f32)
            .max(70.0),
        type_width,
        75.0,
        date_width,
    ];
    if browser.error.is_some() {
        return;
    }
    // Horizontal scrolling preserves usable columns in smaller windows.
    egui::ScrollArea::horizontal()
        .id_salt(("file-columns", side == Side::Remote))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                for (index, (label, sort)) in [
                    ("Name", Sort::Name),
                    ("Type", Sort::Type),
                    ("Size", Sort::Size),
                    (
                        if compact { "Date" } else { "Modified (UTC)" },
                        Sort::Modified,
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    if widths[index] == 0.0 {
                        continue;
                    }
                    let text = if browser.sort == sort {
                        format!(
                            "{label} {}",
                            if browser.descending {
                                "\u{2193}"
                            } else {
                                "\u{2191}"
                            }
                        )
                    } else {
                        label.into()
                    };
                    let (rect, r) = ui
                        .allocate_exact_size(egui::vec2(widths[index], 24.0), egui::Sense::click());
                    r.widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::Role::Button,
                            true,
                            format!("Sort by {label}"),
                        )
                    });
                    let c = if r.hovered() || r.has_focus() {
                        pal(ui).text
                    } else {
                        pal(ui).muted
                    };
                    // Over their cells: names on the left, the rest centered.
                    let (at, align) = if index == 0 {
                        (
                            rect.left_center() + egui::vec2(12.0, 0.0),
                            egui::Align2::LEFT_CENTER,
                        )
                    } else {
                        (rect.center(), egui::Align2::CENTER_CENTER)
                    };
                    ui.painter().text(at, align, text, medium(12.0), c);
                    if r.clicked() {
                        if browser.sort == sort {
                            browser.descending = !browser.descending;
                        } else {
                            browser.sort = sort;
                            browser.descending = false;
                        }
                        browser.anchor = None;
                    }
                }
            });
            let entries: Vec<_> = browser.sorted().into_iter().cloned().collect();
            let row_height = ui.spacing().interact_size.y;
            egui::ScrollArea::vertical()
                .id_salt(("file-rows", side == Side::Remote))
                .max_height(
                    // Room for the line and the button below the list.
                    (ui.available_height() - 62.0).max(70.0),
                )
                .min_scrolled_height(70.0)
                .auto_shrink([false, false])
                .show_rows(ui, row_height, entries.len(), |ui, range| {
                    for index in range {
                        let entry = &entries[index];
                        ui.horizontal(|ui| {
                            let selected = browser.selected.contains(&entry.name);
                            if selected {
                                let row = egui::Rect::from_min_size(
                                    ui.cursor().min,
                                    egui::vec2(ui.available_width(), row_height),
                                );
                                let fill = pal(ui).border_strong;
                                ui.painter().rect_filled(row, 8, fill);
                            }
                            let response = ui.add_sized(
                                [widths[0], row_height],
                                egui::Button::new((RichText::new(&entry.name), egui::Atom::grow()))
                                    .selected(selected)
                                    .fill(egui::Color32::TRANSPARENT)
                                    .stroke(egui::Stroke::NONE)
                                    .truncate()
                                    .sense(egui::Sense::click_and_drag()),
                            );
                            if response.clicked() {
                                response.request_focus();
                                let modifiers = ui.input(|i| i.modifiers);
                                if modifiers.shift {
                                    if let Some(anchor) = browser.anchor {
                                        for e in &entries[anchor.min(index)..=anchor.max(index)] {
                                            browser.selected.insert(e.name.clone());
                                        }
                                    } else {
                                        browser.selected.insert(entry.name.clone());
                                    }
                                } else if modifiers.command {
                                    if !browser.selected.remove(&entry.name) {
                                        browser.selected.insert(entry.name.clone());
                                    }
                                } else {
                                    browser.selected.clear();
                                    browser.selected.insert(entry.name.clone());
                                }
                                browser.anchor = Some(index);
                            }
                            if response.has_focus()
                                && ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::A))
                            {
                                browser
                                    .selected
                                    .extend(entries.iter().map(|e| e.name.clone()));
                            }
                            if (response.double_clicked()
                                || response.has_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                                && entry.kind == Kind::Directory
                            {
                                actions.push(Action::Navigate(
                                    side,
                                    format!(
                                        "{}/{}",
                                        browser.path.trim_end_matches('/'),
                                        entry.name
                                    ),
                                    true,
                                ));
                            }
                            if browser.ready && response.drag_started() {
                                let names = if selected {
                                    browser.selected.iter().cloned().collect()
                                } else {
                                    vec![entry.name.clone()]
                                };
                                response.dnd_set_drag_payload(Drag {
                                    side,
                                    device: device.into(),
                                    path: browser.path.clone(),
                                    names,
                                });
                            }
                            if widths[1] > 0.0 {
                                ui.add_sized(
                                    [widths[1], 26.0],
                                    egui::Label::new(entry.kind.label()),
                                );
                            }
                            ui.add_sized(
                                [widths[2], 26.0],
                                egui::Label::new(if entry.kind == Kind::File {
                                    entry
                                        .size
                                        .map(size_text)
                                        .unwrap_or_else(|| "Unknown".into())
                                } else {
                                    "-".into()
                                }),
                            );
                            let date = entry
                                .modified
                                .and_then(|s| {
                                    jiff::Timestamp::from_second(i64::try_from(s).ok()?).ok()
                                })
                                .map(|t| {
                                    t.strftime(if compact {
                                        "%m-%d %H:%M"
                                    } else {
                                        "%Y-%m-%d %H:%M"
                                    })
                                    .to_string()
                                })
                                .unwrap_or_else(|| "Unknown".into());
                            if widths[3] > 0.0 {
                                ui.add_sized([widths[3], 26.0], egui::Label::new(&date));
                            }
                            response.on_hover_text(format!(
                                "{} · {} · Modified (UTC): {date}",
                                entry.name,
                                entry.kind.label()
                            ));
                        });
                    }
                });
        });
    let count = browser
        .entries
        .iter()
        .filter(|e| !lablink_files::fs::is_staging_name(&e.name))
        .count();
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (text, icon) = if local {
                ("Upload", Icon::Upload)
            } else {
                ("Download", Icon::Download)
            };
            let can = usable && availability.transfers && !browser.selected.is_empty();
            let b = if browser.selected.is_empty() {
                kit::button(text)
            } else {
                kit::primary(text)
            };
            if ui
                .add_enabled(can, b.icon(icon).small())
                .on_hover_text(if local {
                    "Copy to the folder open on the device. Folders include everything in them."
                } else {
                    "Copy to the folder open on this computer. Folders include everything in them."
                })
                .on_disabled_hover_text(if cfg!(target_os = "macos") {
                    "Select files or folders first. Command or Shift selects several."
                } else {
                    "Select files or folders first. Ctrl or Shift selects several."
                })
                .clicked()
            {
                actions.push(Action::Transfer(side));
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                // Below the list, never above it: the list is read again after
                // every transfer, and a row must not move under the pointer.
                if browser.loading {
                    return kit::busy(ui, "Loading\u{2026}");
                }
                kit::small(
                    ui,
                    match (browser.ready, count, browser.selected.len()) {
                        (false, ..) => String::new(),
                        (_, 0, _) => "This folder is empty".into(),
                        (_, 1, 0) => "1 item".into(),
                        (_, n, 0) => format!("{n} items"),
                        (_, n, s) => format!("{s} of {n} selected"),
                    },
                );
            });
        });
    });
}
fn local_home() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/".into())
}
fn size_text(size: u64) -> String {
    if size < 1024 {
        format!("{size} B")
    } else if size < 1024 * 1024 {
        format!("{:.1} KiB", size as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", size as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Replace the asynchronous worker receiver so test events are deterministic.
    // Preferences are never marked loaded, so these tests cannot save settings.
    fn workspace() -> (Files, SyncSender<Event>) {
        let mut files = Files::new(
            PathBuf::from("/nonexistent/lablink-files-gui-test.sock"),
            egui::Context::default(),
        );
        let (tx, events) = mpsc::sync_channel(8);
        files.events = events;
        files.device = Some("first-device".into());
        files.local.path = "/nonexistent/first".into();
        files.remote.path = "/remote/first".into();
        (files, tx)
    }

    #[test]
    fn same_named_devices_keep_preferences_and_listing_events_separate() {
        let (mut files, tx) = workspace();
        files.device = Some("home/device".into());
        files
            .preferences
            .devices
            .entry("lab/device".into())
            .or_default()
            .remote = Some("/lab".into());
        files
            .preferences
            .devices
            .entry("home/device".into())
            .or_default()
            .remote = Some("/home".into());
        for (device, path) in [("lab/device", "/stale-lab"), ("home/device", "/new-home")] {
            tx.send(Event::Listed {
                generation: files.remote.generation,
                device: device.into(),
                side: Side::Remote,
                result: Ok(Listing {
                    path: path.into(),
                    entries: vec![],
                }),
            })
            .unwrap();
        }
        files.drain();
        assert_eq!(files.remote.path, "/new-home");
        assert_eq!(
            files.preferences.devices["lab/device"].remote.as_deref(),
            Some("/lab")
        );
        assert_eq!(
            files.preferences.devices["home/device"].remote.as_deref(),
            Some("/new-home")
        );
        assert!(!files.preferences.devices.contains_key("device"));
    }

    #[test]
    fn same_named_devices_keep_queued_dialog_transfers_qualified() {
        let (mut files, _) = workspace();
        files.device = Some("home/device".into());
        for (device, remote) in [("lab/device", "/lab"), ("home/device", "/home")] {
            files
                .dialog_tx
                .send(DialogResult {
                    device: device.into(),
                    remote: remote.into(),
                    request: DialogRequest::UploadFiles,
                    paths: vec![PathBuf::from("/nonexistent/source.txt")],
                })
                .unwrap();
        }
        files.drain();
        assert_eq!(files.queue.len(), 2);
        assert_eq!(files.queue[0].job.device, "lab/device");
        assert_eq!(files.queue[0].job.remote, "/lab");
        assert_eq!(files.queue[1].job.device, "home/device");
        assert_eq!(files.queue[1].job.remote, "/home");
    }

    #[test]
    fn local_listing_survives_missing_files_daemon_capability() {
        let (mut files, tx) = workspace();
        files.daemon_available = false;
        tx.send(Event::Listed {
            generation: files.local.generation,
            device: "first-device".into(),
            side: Side::Local,
            result: Ok(Listing {
                path: "/local".into(),
                entries: vec![],
            }),
        })
        .unwrap();
        files.drain();
        assert!(files.local.ready);
        assert_eq!(files.local.path, "/local");
        assert!(!files.transfers_ready());
    }

    #[test]
    fn navigation_cancels_edit_in_original_pane() {
        let (mut files, _) = workspace();
        for old in [None, Some("original.txt".into())] {
            files.edit = Some(EditDialog {
                focus: true,
                side: Side::Local,
                old,
                name: "new-name".into(),
            });
            files.navigate(Side::Local, "/nonexistent/second".into(), true);
            assert!(files.edit.is_none());
            assert!(files.notice.as_ref().unwrap().contains("cancelled"));
        }
    }

    #[test]
    fn other_pane_navigation_preserves_edit() {
        let (mut files, _) = workspace();
        files.edit = Some(EditDialog {
            focus: true,
            side: Side::Local,
            old: None,
            name: "new-folder".into(),
        });
        files.navigate(Side::Remote, "/remote/second".into(), true);
        assert!(files.edit.is_some());
    }

    #[test]
    fn transfers_require_both_listings_and_daemon() {
        let (mut files, _) = workspace();
        for daemon in [false, true] {
            for local in [false, true] {
                for remote in [false, true] {
                    files.daemon_available = daemon;
                    files.local.ready = local;
                    files.remote.ready = remote;
                    assert_eq!(files.transfers_ready(), daemon && local && remote);
                }
            }
        }
    }

    #[test]
    fn old_daemon_error_is_visible_and_prevents_transfer() {
        let (mut files, tx) = workspace();
        files.daemon_available = true;
        files.local.ready = true;
        tx.send(Event::Listed {
            generation: files.remote.generation,
            device: "first-device".into(),
            side: Side::Remote,
            result: Err(
                "Files is unavailable in this daemon version; run the matching feature daemon"
                    .into(),
            ),
        })
        .unwrap();
        files.drain();
        assert!(!files.transfers_ready());
        assert!(files
            .remote
            .error
            .as_ref()
            .unwrap()
            .contains("matching feature daemon"));
        assert!(files.local.ready);
    }

    #[test]
    fn upload_dialog_keeps_original_device_and_destination() {
        let (mut files, _tx) = workspace();
        files.device = Some("second-device".into());
        files.remote.path = "/remote/second".into();
        files
            .dialog_tx
            .send(DialogResult {
                device: "first-device".into(),
                remote: "/remote/first".into(),
                request: DialogRequest::UploadFiles,
                paths: vec![PathBuf::from("/nonexistent/source.txt")],
            })
            .unwrap();
        files.drain();
        assert_eq!(files.queue.len(), 1);
        let job = &files.queue[0].job;
        assert_eq!(job.device, "first-device");
        assert_eq!(job.remote, "/remote/first");
        assert_eq!(job.local, PathBuf::from("/nonexistent/source.txt"));
    }

    #[test]
    fn download_dialog_keeps_original_sources_and_destination() {
        let (mut files, _tx) = workspace();
        files.device = Some("second-device".into());
        files.remote.path = "/remote/second".into();
        files
            .dialog_tx
            .send(DialogResult {
                device: "first-device".into(),
                remote: "/remote/first".into(),
                request: DialogRequest::Download(vec!["/remote/first/source.txt".into()]),
                paths: vec![PathBuf::from("/nonexistent/download-destination")],
            })
            .unwrap();
        files.drain();
        assert_eq!(files.queue.len(), 1);
        let job = &files.queue[0].job;
        assert_eq!(job.device, "first-device");
        assert_eq!(job.remote, "/remote/first/source.txt");
        assert_eq!(
            job.local,
            PathBuf::from("/nonexistent/download-destination")
        );
    }

    #[test]
    fn local_browse_dialog_does_not_navigate_new_device() {
        let (mut files, _tx) = workspace();
        files.device = Some("second-device".into());
        files
            .dialog_tx
            .send(DialogResult {
                device: "first-device".into(),
                remote: "/remote/first".into(),
                request: DialogRequest::BrowseLocal,
                paths: vec![PathBuf::from("/nonexistent/different")],
            })
            .unwrap();
        let generation = files.local.generation;
        files.drain();
        assert_eq!(files.local.generation, generation);
        assert_eq!(files.local.path, "/nonexistent/first");
    }

    #[test]
    fn a_selection_outlives_the_same_folder_but_not_a_deleted_file_or_another_folder() {
        let (mut files, tx) = workspace();
        files.remote.selected = ["kept".to_string(), "deleted".into()].into();
        let mut listed = |path: &str| {
            tx.send(Event::Listed {
                generation: files.remote.generation,
                device: "first-device".into(),
                side: Side::Remote,
                result: Ok(Listing {
                    path: path.into(),
                    entries: vec![lablink_files::Entry {
                        name: "kept".into(),
                        kind: Kind::File,
                        size: Some(1),
                        modified: None,
                    }],
                }),
            })
            .unwrap();
            files.drain();
            files.remote.selected.iter().cloned().collect::<Vec<_>>()
        };
        assert_eq!(listed("/remote/first"), ["kept"]);
        assert!(listed("/remote/second").is_empty());
    }

    /// A row that moves while its folder is read again is a click on the wrong
    /// file: the list is read again by itself after every transfer.
    #[test]
    fn rows_stay_in_place_while_a_folder_is_read_again() {
        fn find(shape: &egui::Shape, text: &str) -> Option<f32> {
            match shape {
                egui::Shape::Text(t) if t.galley.text() == text => Some(t.pos.y),
                egui::Shape::Vec(v) => v.iter().find_map(|s| find(s, text)),
                _ => None,
            }
        }
        let mut browser = Browser {
            path: "/data".into(),
            ..Default::default()
        };
        browser.entries = ["tree", "up"]
            .map(|name| lablink_files::Entry {
                name: name.into(),
                kind: Kind::Directory,
                size: None,
                modified: None,
            })
            .into();
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut at = |loading: bool| {
            (browser.loading, browser.ready) = (loading, !loading);
            let mut shapes = vec![];
            for _ in 0..4 {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(560.0, 600.0),
                    )),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| {
                    browser_ui(
                        ui,
                        &mut browser,
                        Side::Remote,
                        ("lab/robot", "robot"),
                        &[],
                        Availability {
                            daemon: true,
                            transfers: true,
                        },
                        &mut vec![],
                    )
                });
                out.textures_delta.clear();
                shapes = out.shapes;
            }
            ["tree", "up", "Loading\u{2026}", "Download"]
                .map(|t| shapes.iter().find_map(|s| find(&s.shape, t)))
        };
        let (before, during) = (at(false), at(true));
        assert!(before[0].is_some() && before[1].is_some(), "{before:?}");
        assert!(before[2].is_none() && during[2].is_some(), "{during:?}");
        assert_eq!(before[..2], during[..2]);
        assert_eq!(before[3], during[3]);
        // Rows are as far apart as the scroll area assumes, so a long list
        // scrolls evenly.
        let step = before[1].unwrap() - before[0].unwrap();
        let spacing = ctx.global_style().spacing.clone();
        let assumed = spacing.interact_size.y + spacing.item_spacing.y;
        assert!((step - assumed).abs() < 0.5, "{step} {assumed}");
    }
}
