//! Application state and UI. All device data comes from `lablinkd` via the
//! worker; setup actions go through `lablink_setup` (also via the worker).

mod details;
pub(crate) use details::{device_form, trust_ui, TrustStep};
mod devices;
mod discover;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "macos")]
use mac::MacWindow;
mod shell;

use crate::files::Files;
use crate::flow::{self, AdoptForm, StepState, TrustPlan};
use crate::health::{self, DoctorPanel};
use crate::icons::Icon;
use crate::kit;
use crate::onboarding::Onboarding;
use crate::ros::{self, RosPanel};
use crate::scan;
use crate::settings::{self, DeviceEdit, Settings};
use crate::term;
use crate::view::{self, Level};
use crate::wizard::{self, Wizard};
use crate::worker::{Cmd, Event, Fail, RunResult, Worker, POLL_INTERVAL};
use eframe::egui::{self, RichText};
use lablink_core::config::Availability;
use lablink_core::explain::{self, Action as Fix};
use lablink_core::model::{
    Color, DeviceDetail, DeviceStatus, DiscoverReport, DiscoveredHost, HistoryEvent, IdentityState,
    PortState,
};
use lablink_core::profile::Profile;
use lablink_core::protocol::DeviceChanges;
use lablink_core::site::{SiteMode, SiteState, SiteStatus, SitesReport};
use lablink_core::time::{format_age, now_ms};
use lablink_setup::service::ServiceStatus;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Devices,
    Files,
    Discover,
    Health,
    Ros,
    Sites,
    Settings,
}

/// Which devices the Devices tab shows.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SiteView {
    /// The site(s) you are at (not AWAY).
    Current,
    /// One site, whatever its state (browsing, not switching).
    Site(String),
    /// A summary of every site.
    All,
}

/// The Adopt dialog for one unmatched discovered host.
struct AdoptDialog {
    host: DiscoveredHost,
    form: AdoptForm,
    /// Site the device joins.
    site: Option<String>,
    busy: bool,
    error: Option<String>,
}

/// Confirmation for removing one device from LabLink.
struct RemoveDialog {
    /// Canonical `site/name`.
    device: String,
    /// What people call it (label or name) plus its site, for the heading.
    title: String,
    /// From the loaded detail; `None` while unknown.
    configured: Option<bool>,
    monitoring: bool,
    busy: bool,
    error: Option<String>,
}

/// What the Remove dialog asked for.
enum RemoveChoice {
    Cancel,
    Remove,
    DisableMonitoring,
}

/// The consequences of removing a device, as the dialog lists them.
fn removal_consequences(configured: Option<bool>) -> Vec<&'static str> {
    let mut v = vec![
        "LabLink stops checking it and deletes what this computer stored about it: its trusted identity, addresses and settings.",
    ];
    match configured {
        Some(true) => v.push(
            "It is defined in config.yaml: its entry and its doctor checks are deleted (the previous file is kept as a backup) and the LabLink service restarts.",
        ),
        Some(false) => v.push("It was added from discovery, so only LabLink's own records change."),
        None => {}
    }
    v.push("Nothing on the device itself changes: its accounts, authorized SSH keys and files stay as they are.");
    v.push("To use it again, add it from Discover and verify its identity again.");
    v
}

/// State of the two-step trust flow for one device.
pub(crate) struct TrustPanel {
    pub(crate) device: String,
    loading: bool,
    plan: Option<TrustPlan>,
    pinning: bool,
    error: Option<String>,
    done: Option<String>,
}

#[derive(Default)]
struct RunPanel {
    command: String,
    busy: bool,
    result: Option<Result<RunResult, Fail>>,
}

struct TestSsh {
    device: String,
    busy: bool,
    result: Option<Result<RunResult, Fail>>,
}

/// A message about something that just happened.
struct Toast {
    ok: bool,
    text: String,
    at: Instant,
}

/// What the last look for a newer version said.
#[derive(Default)]
struct Updates {
    busy: bool,
    result: Option<Result<crate::worker::UpdateReport, String>>,
}

pub struct App {
    files: Files,
    worker: Worker,
    rx: Receiver<Event>,
    ctx: egui::Context,
    terminal_tx: std::sync::mpsc::Sender<(bool, String)>,
    terminal_rx: Receiver<(bool, String)>,
    socket: PathBuf,
    config_path: PathBuf,
    tab: Tab,
    view: SiteView,

    /// Every device of every site (the views filter).
    devices: Vec<DeviceStatus>,
    tailnets: Vec<lablink_core::model::TailnetStatus>,
    sites: Vec<SiteStatus>,
    site_mode: SiteMode,
    /// The latest `lablink sites` report (evidence and local signals).
    sites_report: Option<Result<SitesReport, Fail>>,
    daemon_version: Option<String>,
    daemon_build_warning: Option<String>,
    files_daemon_warning: Option<String>,
    daemon_uptime_s: Option<u64>,
    poll_error: Option<Fail>,
    /// The daemon was asked at least once: "nothing" now means nothing.
    polled: bool,
    /// Devices of the configuration and whether each may be asleep.
    availability: BTreeMap<String, Availability>,
    config_saving: bool,
    updates: Updates,
    /// Service state, fetched when the daemon becomes unreachable (not polled).
    service: Option<ServiceStatus>,
    service_busy: bool,

    selected: Option<String>,
    detail: Option<DeviceDetail>,
    detail_error: Option<String>,
    edit: DeviceEdit,
    edit_orig: DeviceEdit,
    /// Device the edit fields were last loaded for; reset to reload them.
    edit_for: Option<String>,
    show_edit: bool,
    history: Option<Result<Vec<HistoryEvent>, Fail>>,
    history_loading: bool,
    run: RunPanel,
    test_ssh: Option<TestSsh>,

    discovered: Vec<DiscoveredHost>,
    discovered_error: Option<String>,
    discover_busy: bool,
    /// The logo texture for the header, uploaded on first use.
    logo: Option<egui::TextureHandle>,
    /// A one-time scan waiting for confirmation.
    scan_confirm: Option<scan::Offer>,
    /// The one-time scan running now, and when it started.
    scanning: Option<(scan::Offer, Instant)>,
    /// What the latest discovery actively scanned.
    last_scans: Vec<String>,
    discover_report: Option<Result<DiscoverReport, Fail>>,

    /// The result of the last action, on whatever page it was started.
    toast: Option<Toast>,
    adopt: Option<AdoptDialog>,
    trust: Option<TrustPanel>,
    doctor: DoctorPanel,
    ros: RosPanel,
    ros_loaded: Instant,
    /// Picked in the system's panel, for the ROS page.
    ros_folder: std::sync::Arc<std::sync::Mutex<Option<std::path::PathBuf>>>,
    wizard: Option<Wizard>,
    settings: Option<Settings>,
    /// Preferred terminal from the config's `preferences`.
    terminal: Option<String>,
    onboarding: Option<Onboarding>,
    remove: Option<RemoveDialog>,
    /// macOS: what closing and quitting do.
    #[cfg(target_os = "macos")]
    mac: MacWindow,
}

/// What the pages need from the configuration file.
fn read_config(path: &std::path::Path) -> (Option<String>, BTreeMap<String, Availability>) {
    let Ok(c) = lablink_core::Config::load(path) else {
        return Default::default();
    };
    let devices = c
        .sites
        .iter()
        .flat_map(|s| {
            s.devices.iter().map(|d| {
                (
                    lablink_core::config::device_id(&s.id, &d.name),
                    d.availability,
                )
            })
        })
        .collect();
    (c.preferences.terminal, devices)
}

/// The setup opens by itself only for a new user: without a configuration,
/// and not again once it was finished or skipped.
fn first_run(config: &std::path::Path, preferences: &std::path::Path) -> bool {
    lablink_setup::init::needs_setup(config)
        && !lablink_files::preferences::Preferences::load(preferences)
            .is_ok_and(|p| p.onboarding_seen)
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        crate::theme::install(&cc.egui_ctx);
        let socket = lablink_core::paths::default_socket_path();
        let config_path = lablink_core::paths::default_config_path();
        let (worker, rx) = Worker::spawn(socket.clone(), cc.egui_ctx.clone());
        let wizard = first_run(
            &config_path,
            &lablink_files::preferences::Preferences::path(),
        )
        .then(|| Wizard::new(config_path.clone(), socket.clone()));
        let (terminal, availability) = read_config(&config_path);
        // Reads a directory: an existing connection shows the ROS workspace.
        worker.send(Cmd::Ros(ros::Cmd::Load));
        let (terminal_tx, terminal_rx) = std::sync::mpsc::channel();
        Self {
            ctx: cc.egui_ctx.clone(),
            terminal_tx,
            terminal_rx,
            files: Files::new(socket.clone(), cc.egui_ctx.clone()),
            worker,
            rx,
            terminal,
            availability,
            config_saving: false,
            polled: false,
            updates: Updates::default(),
            socket,
            config_path,
            tab: Tab::Devices,
            view: SiteView::Current,
            devices: Vec::new(),
            tailnets: Vec::new(),
            sites: Vec::new(),
            site_mode: SiteMode::Auto,
            sites_report: None,
            daemon_version: None,
            daemon_build_warning: None,
            files_daemon_warning: None,
            daemon_uptime_s: None,
            poll_error: None,
            service: None,
            service_busy: false,
            selected: None,
            detail: None,
            detail_error: None,
            edit: DeviceEdit::from_status(&placeholder()),
            edit_orig: DeviceEdit::from_status(&placeholder()),
            edit_for: None,
            show_edit: false,
            history: None,
            history_loading: false,
            run: RunPanel::default(),
            test_ssh: None,
            discovered: Vec::new(),
            discovered_error: None,
            discover_busy: false,
            logo: None,
            scan_confirm: None,
            scanning: None,
            last_scans: Vec::new(),
            discover_report: None,
            toast: None,
            adopt: None,
            trust: None,
            doctor: DoctorPanel::default(),
            ros: RosPanel::default(),
            ros_loaded: Instant::now(),
            ros_folder: Default::default(),
            wizard,
            settings: None,
            onboarding: None,
            remove: None,
            #[cfg(target_os = "macos")]
            mac: MacWindow::install(&cc.egui_ctx),
        }
    }

    fn reload_config(&mut self) {
        (self.terminal, self.availability) = read_config(&self.config_path);
    }

    /// It is defined to sleep or to be switched off at times.
    fn on_demand(&self, id: &str) -> bool {
        self.availability.get(id) == Some(&Availability::OnDemand)
    }

    fn say(&mut self, ok: bool, text: impl Into<String>) {
        self.toast = Some(Toast {
            ok,
            text: text.into(),
            at: Instant::now(),
        });
    }

    /// Something is open that Escape and the shortcuts belong to.
    fn dialog_open(&self) -> bool {
        self.wizard.is_some()
            || self.onboarding.is_some()
            || self.adopt.is_some()
            || self.remove.is_some()
            || self.scan_confirm.is_some()
    }

    fn open_wizard(&mut self) {
        self.wizard = Some(Wizard::new(self.config_path.clone(), self.socket.clone()));
        self.worker.send(Cmd::Discovered);
    }

    fn close_wizard(&mut self) {
        self.wizard = None;
        self.trust = None;
        // It may have written the configuration.
        self.settings = None;
        self.files.set_onboarding_seen();
        self.reload_config();
        self.tab = Tab::Devices;
        self.refresh();
    }

    fn refresh(&mut self) {
        self.worker.refresh();
        if let Some(d) = self.selected.clone() {
            self.worker.send(Cmd::Inspect(d));
        }
        if self.tab == Tab::Discover {
            self.worker.send(Cmd::Discovered);
        }
    }

    fn select(&mut self, name: String) {
        self.tab = Tab::Devices;
        if self.selected.as_deref() == Some(&name) {
            return;
        }
        self.detail = None;
        self.detail_error = None;
        self.history = None;
        self.history_loading = false;
        self.run = RunPanel::default();
        self.test_ssh = None;
        self.trust = None;
        self.edit_for = None;
        self.show_edit = false;
        self.worker.send(Cmd::Inspect(name.clone()));
        self.selected = Some(name);
    }

    fn start_discover(&mut self) {
        self.discover_busy = true;
        self.discover_report = None;
        self.tab = Tab::Discover;
        self.worker.send(Cmd::Discover(None));
    }

    /// Passive discovery plus one scan of an approved, attached network the
    /// person confirmed. The daemon re-checks the range before sending
    /// anything.
    fn start_scan(&mut self, offer: scan::Offer) {
        self.discover_busy = true;
        self.worker.send(Cmd::Discover(Some(offer.cidr.clone())));
        self.scanning = Some((offer, Instant::now()));
    }

    fn start_doctor(&mut self, scope: String, devices: Vec<String>) {
        self.doctor.scope = scope.clone();
        self.doctor.busy = true;
        self.doctor.result = None;
        self.worker.send(Cmd::Doctor { scope, devices });
    }

    /// Step 1 of trust: scan only. Nothing is pinned by this request.
    fn start_trust(&mut self, device: &str) {
        self.trust = Some(TrustPanel {
            device: device.to_string(),
            loading: true,
            plan: None,
            pinning: false,
            error: None,
            done: None,
        });
        self.worker.send(Cmd::TrustPreview(device.to_string()));
    }

    /// Launch the terminal off the UI thread (the launch is judged for up to
    /// a second or two); the outcome arrives in `terminal_rx` and becomes the
    /// notice, so a refused launch is shown instead of silent.
    fn open_terminal(&mut self, args: &[&str]) {
        let shown = args.join(" ");
        let owned: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let preferred = self.terminal.clone();
        let tx = self.terminal_tx.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            let outcome = match term::open_lablink_in_terminal(&refs, preferred.as_deref()) {
                Ok(t) => (true, format!("Opened a terminal ({t}).")),
                Err(e) => (
                    false,
                    format!(
                        "The terminal did not open. Choose another one in Settings, or run the command yourself: lablink {shown}{}{e}",
                        view::DETAILS
                    ),
                ),
            };
            let _ = tx.send(outcome);
            ctx.request_repaint();
        });
    }

    fn apply_changes(&mut self, device: &str, changes: DeviceChanges) {
        self.worker.send(Cmd::Apply {
            device: device.to_string(),
            changes,
        });
    }

    fn drain_events(&mut self) {
        while let Ok(outcome) = self.terminal_rx.try_recv() {
            self.say(outcome.0, outcome.1);
        }
        while let Ok(ev) = self.rx.try_recv() {
            self.handle(ev);
        }
    }

    fn handle(&mut self, ev: Event) {
        match ev {
            Event::Ros(e) => self.ros.handle(e),
            Event::Poll {
                status,
                version,
                build_warning,
                files_warning,
            } => {
                self.polled = true;
                match status {
                    Ok(report) => {
                        // The machines of the tailnets are devices like any
                        // other here; the daemon lists them apart.
                        self.devices = report.devices;
                        for p in report.tailnets.iter().flat_map(|t| &t.peers) {
                            if let Some(s) = &p.status {
                                if !self.devices.iter().any(|d| d.id == s.id) {
                                    self.devices.push(s.clone());
                                }
                            }
                        }
                        self.tailnets = report.tailnets;
                        self.sites = report.sites;
                        self.site_mode = report.site_mode;
                        if let SiteView::Site(id) = &self.view {
                            if !self.sites.iter().any(|s| &s.id == id) {
                                self.view = SiteView::Current;
                            }
                        }
                        self.daemon_version = version;
                        self.daemon_build_warning = build_warning;
                        self.files_daemon_warning = files_warning;
                        self.daemon_uptime_s = Some(report.daemon.uptime_s);
                        if self.poll_error.take().is_some() {
                            // Back after an outage: what the outage view showed
                            // (service state, discovered hosts) is stale.
                            self.worker.send(Cmd::Service);
                            self.worker.send(Cmd::Discovered);
                        }
                        if let Some(d) = self.selected.clone() {
                            self.worker.send(Cmd::Inspect(d));
                        }
                    }
                    Err(f) => {
                        // Never show stale green cards for a daemon we cannot reach.
                        self.devices.clear();
                        self.tailnets.clear();
                        self.sites.clear();
                        self.daemon_version = None;
                        self.daemon_build_warning = None;
                        self.files_daemon_warning = None;
                        self.daemon_uptime_s = None;
                        if self.poll_error.is_none() && f.unavailable {
                            // Once per outage: how can the daemon be started?
                            self.worker.send(Cmd::Service);
                        }
                        self.poll_error = Some(f);
                    }
                }
            }
            Event::Detail(name, result) => {
                if self.selected.as_deref() != Some(&name) {
                    return;
                }
                match result {
                    Ok(d) => {
                        if self.edit_for.as_deref() != Some(&name) {
                            self.edit_orig = DeviceEdit::from_status(&d.status);
                            self.edit = self.edit_orig.clone();
                            self.edit_for = Some(name);
                        }
                        self.detail = Some(*d);
                        self.detail_error = None;
                    }
                    Err(f) => self.detail_error = Some(f.message),
                }
            }
            Event::History(name, result) => {
                if self.selected.as_deref() == Some(&name) {
                    self.history = Some(result);
                    self.history_loading = false;
                }
            }
            Event::Discovered(result) => match result {
                Ok(list) => {
                    self.discovered = list;
                    self.discovered_error = None;
                }
                Err(f) => self.discovered_error = Some(f.message),
            },
            Event::DiscoverDone(result) => {
                self.discover_busy = false;
                self.scanning = None;
                if let Ok(r) = &result {
                    self.discovered = r.discovered.clone();
                    self.last_scans = scan::scanned(r);
                }
                self.discover_report = Some(result);
                self.worker.refresh();
            }
            Event::Applied(name, result) => {
                let msg = match result {
                    Ok(()) => (true, "Saved.".to_string()),
                    Err(f) => (false, f.message),
                };
                if let Some(s) = self.settings.as_mut().filter(|_| self.tab == Tab::Settings) {
                    s.message = Some(msg.clone());
                }
                self.say(msg.0, msg.1);
                self.edit_for = None; // reload fields from the daemon's answer
                self.worker.refresh();
                self.worker.send(Cmd::Inspect(name));
            }
            Event::Adopted(ip, name, result) => match result {
                Ok(id) => {
                    self.adopt = None;
                    self.worker.refresh();
                    self.worker.send(Cmd::Discovered);
                    if let Some(w) = self.wizard.as_mut() {
                        w.adopted(&ip, Ok(id));
                        return;
                    }
                    self.say(true, format!("Added {name}. Next: verify its identity."));
                    self.select(id);
                }
                Err(f) => {
                    if let Some(w) = self.wizard.as_mut() {
                        w.adopted(&ip, Err(f.message.clone()));
                    }
                    if let Some(a) = self.adopt.as_mut().filter(|a| a.host.ip == ip) {
                        a.busy = false;
                        a.error = Some(f.message.clone());
                    }
                }
            },
            Event::Sites(r) => self.sites_report = Some(r),
            Event::SiteModeSet(r) => {
                match &r {
                    Ok(rep) => {
                        self.site_mode = rep.mode.clone();
                        self.sites = rep.sites.clone();
                        let text = match &rep.mode {
                            SiteMode::Auto => {
                                "LabLink detects your site automatically again.".to_string()
                            }
                            SiteMode::Manual(id) => format!(
                                "Using {}. Choose Detect automatically to go back.",
                                self.site_name(id)
                            ),
                        };
                        self.say(true, text);
                    }
                    Err(f) => self.say(false, f.message.clone()),
                }
                self.sites_report = Some(r);
                self.worker.refresh();
            }
            Event::TrustPreview(name, result) => {
                let mismatch = self
                    .devices
                    .iter()
                    .any(|d| d.id == name && d.identity == IdentityState::Mismatch);
                if let Some(p) = self.trust.as_mut().filter(|p| p.device == name) {
                    p.loading = false;
                    match result {
                        Ok(r) => p.plan = Some(TrustPlan::from_preview(&r, mismatch)),
                        Err(f) => p.error = Some(f.message),
                    }
                }
            }
            Event::TrustPinned(name, result) => {
                if let Some(p) = self.trust.as_mut().filter(|p| p.device == name) {
                    p.pinning = false;
                    match result {
                        Ok(r) => {
                            p.done = Some(format!(
                                "Verified. LabLink trusts this device from now on ({} key(s)).",
                                r.pinned_now.len()
                            ));
                            p.plan = None;
                            p.error = None;
                        }
                        Err(f) => p.error = Some(f.message),
                    }
                }
                self.worker.refresh();
                self.worker.send(Cmd::Inspect(name));
            }
            Event::Doctor(scope, result) => self.doctor.finished(scope, result),
            Event::Ran(name, result) => {
                if self.selected.as_deref() == Some(&name) {
                    self.run.busy = false;
                    self.run.result = Some(result);
                }
            }
            Event::TestSsh(name, result) => {
                if let Some(t) = self.test_ssh.as_mut().filter(|t| t.device == name) {
                    t.busy = false;
                    t.result = Some(result);
                }
                self.worker.refresh();
            }
            Event::Setup(steps) => {
                self.reload_config();
                self.worker.refresh();
                // The person asked for "set up and find devices".
                if self.wizard.as_mut().is_some_and(|w| w.finished(steps)) {
                    self.start_discover();
                }
            }
            Event::Service(st) => {
                self.service_busy = false;
                if let Some(s) = self.settings.as_mut() {
                    s.service = Some(st.clone());
                    s.service_busy = false;
                }
                self.service = Some(st);
            }
            Event::ServiceDone(action, r) => {
                let (ok, text) = service_banner(action, &r);
                self.say(ok, text);
                self.worker.send(Cmd::Service);
                self.worker.refresh();
            }
            Event::Removed(device, r) => match r {
                Ok(summary) => {
                    self.remove = None;
                    self.say(true, summary);
                    self.reload_config();
                    self.settings = None;
                    // Stop showing it now; the next poll confirms.
                    self.devices.retain(|d| d.id != device);
                    if self.selected.as_deref() == Some(device.as_str()) {
                        self.selected = None;
                        self.detail = None;
                    }
                    self.worker.refresh();
                    self.worker.send(Cmd::Discovered);
                }
                Err(e) => {
                    if let Some(d) = self.remove.as_mut().filter(|d| d.device == device) {
                        d.busy = false;
                        d.error = Some(e);
                    } else {
                        self.say(false, format!("Could not remove {device}: {e}"));
                    }
                }
            },
            Event::ConfigSaved(r) => {
                if std::mem::take(&mut self.config_saving) {
                    // From a device's page; an open Settings page is stale now.
                    self.settings = None;
                    match &r {
                        Ok(_) => self.say(true, "Saved."),
                        Err(e) => self.say(false, e.clone()),
                    }
                }
                if let Some(s) = self.settings.as_mut() {
                    s.saved(r);
                }
                self.reload_config();
                self.worker.refresh();
            }
            Event::Update(r) => {
                self.updates.busy = false;
                self.updates.result = Some(r);
            }
        }
    }

    /// ROS Connect is part of the navigation unless the person hid it.
    fn ros_enabled(&self) -> bool {
        self.files.ros_workspace().unwrap_or(true)
    }

    fn ros_tab(&mut self, ui: &mut egui::Ui) {
        // The daemon changes connections too. Reading them is a few files.
        if self.ros_loaded.elapsed() > POLL_INTERVAL {
            self.ros_loaded = Instant::now();
            self.worker.send(Cmd::Ros(ros::Cmd::Load));
        }
        let devices: Vec<DeviceStatus> = self
            .devices
            .iter()
            .filter(|d| d.in_reach() && view::connected(d) || self.ros.has(&d.id))
            .cloned()
            .collect();
        let folder = self
            .ros_folder
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let mut actions: Vec<ros::Action> =
            folder.map(|p| self.ros.use_env(p)).into_iter().collect();
        actions.extend(self.ros.ui(ui, &devices));
        for a in actions {
            match a {
                ros::Action::Run(c) => self.worker.send(Cmd::Ros(c)),
                ros::Action::Terminal(args) => {
                    let args: Vec<&str> = args.iter().map(String::as_str).collect();
                    self.open_terminal(&args);
                }
                ros::Action::Details(id) => self.select(id),
                ros::Action::ChooseEnv => {
                    #[cfg(target_os = "macos")]
                    {
                        let (slot, ctx) = (self.ros_folder.clone(), ui.ctx().clone());
                        crate::files::pick_folder(
                            "Choose the folder of a ROS 2 environment",
                            move |p| {
                                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
                                ctx.request_repaint();
                            },
                        );
                    }
                }
            }
        }
    }

    /// The device is a machine of a tailnet only, or its site is away: it is
    /// used through the tailnet.
    fn is_remote(&self, d: &DeviceStatus) -> bool {
        d.tailnet.is_some()
            && !self
                .sites
                .iter()
                .any(|s| s.id == d.site && s.state != SiteState::Away)
    }

    /// Devices of the current view.
    fn visible_devices(&self) -> Vec<DeviceStatus> {
        self.devices
            .iter()
            .filter(|d| match &self.view {
                // Also what a tailnet knows but does not reach now.
                SiteView::Current => d.in_reach() || d.tailnet.is_some(),
                SiteView::Site(id) => &d.site == id,
                SiteView::All => true,
            })
            .cloned()
            .collect()
    }

    fn site_name(&self, id: &str) -> String {
        self.sites
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| id.to_string())
    }

    fn sites_tab(&mut self, ui: &mut egui::Ui) {
        if self.settings.is_none() {
            self.settings = Some(Settings::load(self.config_path.clone()));
            self.worker.send(Cmd::Service);
        }
        let report = self
            .sites_report
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .cloned();
        let actions = self
            .settings
            .as_mut()
            .map(|s| s.sites_ui(ui, report.as_ref(), &self.tailnets))
            .unwrap_or_default();
        self.settings_actions(actions);
    }

    fn settings_tab(&mut self, ui: &mut egui::Ui) {
        if self.settings.is_none() {
            self.open_settings();
        }
        let devices = self.devices.clone();
        let mut general = settings::General {
            appearance: self.files.appearance().to_string(),
            ros: self.ros_enabled(),
            ros_mode: self.ros.default_mode(),
            daemon: match (&self.daemon_version, self.daemon_uptime_s) {
                (Some(v), Some(up)) => Some(format!("lablinkd {v}, up {}", format_age(up * 1000))),
                _ => None,
            },
            update_busy: self.updates.busy,
            update: self.updates.result.clone(),
        };
        let before = (general.appearance.clone(), general.ros, general.ros_mode);
        let actions = self
            .settings
            .as_mut()
            .map(|s| s.ui(ui, &mut general, &devices))
            .unwrap_or_default();
        if general.appearance != before.0 {
            crate::theme::apply(ui.ctx(), &general.appearance);
            self.files.set_appearance(general.appearance);
        }
        if general.ros != before.1 {
            self.files.set_ros_workspace(general.ros);
        }
        if let Some(m) = general.ros_mode.filter(|_| general.ros_mode != before.2) {
            self.worker.send(Cmd::Ros(ros::Cmd::DefaultMode(m)));
        }
        self.settings_actions(actions);
    }

    fn settings_actions(&mut self, actions: Vec<settings::Action>) {
        for a in actions {
            match a {
                settings::Action::Save(cfg) => {
                    if let Some(settings) = &self.settings {
                        self.worker.send(Cmd::SaveConfig {
                            cfg,
                            expected: Box::new(settings.orig.clone()),
                            path: self.config_path.clone(),
                        });
                    }
                }
                settings::Action::Service(a) => {
                    if let Some(s) = self.settings.as_mut() {
                        s.service_busy = true;
                    }
                    self.worker.send(Cmd::ServiceControl(a));
                }
                settings::Action::RefreshService => self.worker.send(Cmd::Service),
                settings::Action::ApplyDevice(n, c) => self.apply_changes(&n, c),
                settings::Action::Reload => {
                    self.settings = Some(Settings::load(self.config_path.clone()));
                    self.worker.send(Cmd::Service);
                }
                settings::Action::RefreshSites => self.worker.send(Cmd::Sites),
                settings::Action::CheckUpdate => {
                    self.updates.busy = true;
                    self.worker.send(Cmd::UpdateCheck);
                }
                settings::Action::HoldUpdates(on) => {
                    self.updates.busy = true;
                    self.worker.send(Cmd::UpdateHold(on));
                }
                settings::Action::InstallUpdate => self.open_terminal(&["update"]),
                settings::Action::Wizard => self.open_wizard(),
            }
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.files.drain();
        crate::theme::apply(ctx, self.files.appearance());
        #[cfg(target_os = "macos")]
        self.mac_window(ctx);
    }

    #[cfg(target_os = "macos")]
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        self.mac_menu_input(ctx, raw);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Idle cost: one repaint per poll interval (and one per worker result).
        ctx.request_repaint_after(POLL_INTERVAL);
        self.shortcuts(&ctx);
        if self.wizard.is_some() {
            egui::CentralPanel::no_frame()
                .frame(egui::Frame::new().fill(crate::theme::pal(ui).bg))
                .show(ui, |ui| self.wizard_page(ui));
        } else {
            self.sidebar(ui);
            self.top_notices(ui);
            egui::CentralPanel::no_frame()
                .frame(egui::Frame::new().fill(crate::theme::pal(ui).bg))
                .show(ui, |ui| self.tab_page(ui));
            if let Some(device) = self.files.take_details_request() {
                self.select(device);
            }
            self.scan_window(&ctx);
            self.adopt_window(&ctx);
            self.remove_window(&ctx);
        }
        if let Some(w) = self.onboarding.as_mut() {
            if w.show(
                &ctx,
                &self.socket,
                &self.config_path,
                &self.sites,
                self.terminal.as_deref(),
            ) {
                self.onboarding = None;
                self.reload_config();
                self.refresh();
                self.worker.send(Cmd::Discovered);
            }
        }
        self.toast(&ctx);
        #[cfg(target_os = "macos")]
        self.mac_copy_out(&ctx);
    }
}

impl App {
    fn tab_page(&mut self, ui: &mut egui::Ui) {
        let down = self.poll_error.as_ref().is_some_and(|f| f.unavailable);
        if down && !matches!(self.tab, Tab::Sites | Tab::Settings) {
            self.daemon_down(ui);
            return;
        }
        match self.tab {
            Tab::Devices if self.selected.is_some() => self.details(ui),
            Tab::Devices => self.devices_page(ui),
            Tab::Discover => self.discover_page(ui),
            Tab::Health => {
                // What can be checked from here: the site(s) you are at, and
                // what a tailnet reaches.
                let devices: Vec<(DeviceStatus, bool)> = self
                    .devices
                    .iter()
                    .filter(|d| d.in_reach() && view::connected(d))
                    .map(|d| (d.clone(), self.on_demand(&d.id)))
                    .collect();
                match health::ui(ui, &self.doctor, &devices) {
                    Some(health::Action::RunAll) => {
                        // Without names only the sites are checked.
                        let ids = if devices.iter().any(|(d, _)| d.tailnet.is_some()) {
                            devices.iter().map(|(d, _)| d.id.clone()).collect()
                        } else {
                            Vec::new()
                        };
                        self.start_doctor("all".into(), ids)
                    }
                    Some(health::Action::RunOne(n)) => self.start_doctor(n.clone(), vec![n]),
                    Some(health::Action::Select(n)) => self.select(n),
                    None => {}
                }
            }
            Tab::Ros => self.ros_tab(ui),
            Tab::Settings => self.settings_tab(ui),
            Tab::Sites => self.sites_tab(ui),
            Tab::Files => self.files_tab(ui),
        }
    }

    fn files_tab(&mut self, ui: &mut egui::Ui) {
        let visible = self.visible_devices();
        let devices: Vec<(String, String)> = files_device_refs(&visible)
            .into_iter()
            .map(|id| {
                let name = visible
                    .iter()
                    .find(|d| d.id == id)
                    .map_or(id.clone(), |d| view::unique_name(d, &visible));
                (id, name)
            })
            .collect();
        let selected_ready = self
            .files
            .selected_device()
            .is_none_or(|id| devices.iter().any(|d| d.0 == id));
        let available = self.poll_error.is_none()
            && self.daemon_version.is_some()
            && self.daemon_build_warning.is_none()
            && self.files_daemon_warning.is_none()
            && selected_ready;
        self.files.ui(
            ui,
            &devices,
            available,
            self.files_daemon_warning.as_deref(),
        );
    }

    fn wizard_page(&mut self, ui: &mut egui::Ui) {
        let Some(mut w) = self.wizard.take() else {
            return;
        };
        let live = wizard::Live {
            devices: &self.devices,
            discovered: &self.discovered,
            searching: self.discover_busy,
            report: self.discover_report.as_ref().and_then(|r| r.as_ref().ok()),
            search_error: self
                .discover_report
                .as_ref()
                .and_then(|r| r.as_ref().err())
                .map(|f| f.message.clone()),
            service: self.poll_error.is_none() && self.polled,
            site: self.active_site(),
            offers: scan::offers(&self.sites),
        };
        let actions = w.ui(ui, &live, self.trust.as_mut());
        self.wizard = Some(w);
        for a in actions {
            match a {
                wizard::Action::Apply(opts) => self.worker.send(Cmd::Setup(Box::new(opts))),
                wizard::Action::Discover => self.start_discover(),
                wizard::Action::Scan(offer) => self.start_scan(offer),
                wizard::Action::Adopt(cmd) => self.worker.send(*cmd),
                wizard::Action::ByAddress => self.connect_by_address(),
                wizard::Action::Verify(id) => self.start_trust(&id),
                wizard::Action::Trust(step) => self.trust_step(step),
                wizard::Action::Login(id) => {
                    if let Some(d) = self.devices.iter().find(|d| d.id == id) {
                        self.onboarding = Some(Onboarding::for_device(d));
                    }
                }
                wizard::Action::Ros(id) => {
                    self.close_wizard();
                    self.open_ros(id);
                }
                wizard::Action::Close => self.close_wizard(),
            }
        }
    }
}

// ---- free drawing helpers ------------------------------------------------

/// Stand-in until the first detail arrives.
pub(crate) fn placeholder() -> DeviceStatus {
    DeviceStatus {
        name: String::new(),
        id: String::new(),
        site: "default".into(),
        site_name: "Default".into(),
        site_state: lablink_core::site::SiteState::Active,
        label: None,
        color: Color::Gray,
        ip: None,
        discovery: lablink_core::model::DiscoveryState::NeverSeen,
        network: lablink_core::model::NetworkState::Unknown,
        ssh_port: PortState::Unknown,
        ssh_auth: lablink_core::model::AuthState::Unknown,
        identity: IdentityState::Unknown,
        latency_ms: None,
        last_seen_ms: None,
        username: None,
        interface: None,
        network_name: None,
        via: None,
        tailnet: None,
        monitoring: true,
        reasons: vec![],
        services: vec![],
        profile: None,
        capabilities: vec![],
    }
}

fn site_state_text(s: &SiteStatus) -> String {
    match s.state {
        SiteState::Active => "Active".into(),
        SiteState::Away => "Away".into(),
        SiteState::Unknown => "Not confirmed".into(),
    }
}

/// How a site is doing, in words. One you are away from is never a failure.
fn site_readiness(s: &SiteStatus) -> (&'static str, Level) {
    let c = s.devices;
    match s.state {
        SiteState::Away => ("Away", Level::Neutral),
        SiteState::Unknown => ("Not confirmed", Level::Warn),
        SiteState::Active if c.red > 0 => ("Not ready", Level::Bad),
        SiteState::Active if c.yellow > 0 || c.gray > 0 => ("Needs attention", Level::Warn),
        SiteState::Active => ("Ready", Level::Good),
    }
}

fn files_device_ready(d: &DeviceStatus) -> bool {
    d.ssh_port != PortState::Disabled && d.identity == IdentityState::Verified && d.in_reach()
}

fn files_device_refs(devices: &[DeviceStatus]) -> Vec<String> {
    devices
        .iter()
        .filter(|d| files_device_ready(d))
        .map(|d| d.id.clone())
        .collect()
}

/// The banner after a service action. A start only reads as success once
/// the daemon answered (see `lablink_setup::service::run_verified`).
fn service_banner(action: &str, r: &Result<String, String>) -> (bool, String) {
    match r {
        Ok(m) => (true, format!("Done: {m}")),
        Err(e) if matches!(action, "install" | "start" | "restart") => (
            false,
            format!("The LabLink service did not start.{}{e}", view::DETAILS),
        ),
        Err(e) => (
            false,
            format!(
                "Could not {action} the LabLink service.{}{e}",
                view::DETAILS
            ),
        ),
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;

    #[test]
    fn a_start_reads_as_success_only_when_the_daemon_answered() {
        let ok = service_banner(
            "start",
            &Ok("started lablinkd.service; lablinkd 0.4.3 answers on /run/user/1001/lablink/lablinkd.sock (pid 42)".into()),
        );
        assert!(ok.0 && ok.1.contains("answers"), "{ok:?}");
        let down = service_banner(
            "start",
            &Err("lablinkd exited with status 1; systemd keeps restarting it; its last message: lablinkd: state dir /x must belong to you with mode 0700".into()),
        );
        assert!(!down.0);
        assert!(
            down.1.starts_with("The LabLink service did not start"),
            "{down:?}"
        );
        assert!(
            down.1.contains("mode 0700"),
            "the daemon's own reason is shown: {down:?}"
        );
        assert!(!down.1.contains("done"));
        let stop = service_banner(
            "stop",
            &Err("systemctl --user stop lablinkd.service failed".into()),
        );
        assert!(!stop.0 && stop.1.starts_with("Could not stop"));
    }

    #[test]
    fn removal_dialog_says_the_device_is_not_touched() {
        for configured in [None, Some(false), Some(true)] {
            let lines = removal_consequences(configured);
            assert!(lines
                .iter()
                .any(|l| l.starts_with("Nothing on the device itself changes")));
        }
        assert!(removal_consequences(Some(true))
            .iter()
            .any(|l| l.contains("backup")));
        assert!(!removal_consequences(Some(false))
            .iter()
            .any(|l| l.contains("config.yaml")));
    }

    #[test]
    fn files_selector_keeps_duplicate_names_qualified_by_site() {
        let mut first = placeholder();
        first.name = "device".into();
        first.id = "lab/device".into();
        first.site = "lab".into();
        first.identity = IdentityState::Verified;
        first.ssh_port = PortState::Open;
        let mut second = first.clone();
        second.id = "home/device".into();
        second.site = "home".into();
        assert_eq!(
            files_device_refs(&[first, second]),
            ["lab/device", "home/device"]
        );
    }

    #[test]
    fn files_actions_require_verified_identity_and_available_site() {
        let mut device = placeholder();
        device.id = "lab/device".into();
        device.identity = IdentityState::Verified;
        device.ssh_port = PortState::Open;
        assert!(files_device_ready(&device));
        for identity in [
            IdentityState::Unknown,
            IdentityState::Unverified,
            IdentityState::Mismatch,
        ] {
            device.identity = identity;
            assert!(!files_device_ready(&device));
        }
        device.identity = IdentityState::Verified;
        device.site_state = SiteState::Away;
        assert!(!files_device_ready(&device));
        // Away, but a tailnet reaches it.
        let route = |online| {
            Some(lablink_core::model::TailnetRoute {
                name: "Lab".into(),
                online,
            })
        };
        device.tailnet = route(true);
        assert!(files_device_ready(&device));
        device.tailnet = route(false);
        assert!(!files_device_ready(&device));
        device.tailnet = None;
        device.site_state = SiteState::Active;
        device.ssh_port = PortState::Disabled;
        assert!(!files_device_ready(&device));
    }

    /// Only a new user sees the setup by itself: with a configuration, or
    /// after it was finished or skipped once, it stays closed.
    #[test]
    fn setup_opens_by_itself_for_new_users_only() {
        use lablink_files::preferences::Preferences;
        let t = tempfile::tempdir().unwrap();
        let (cfg, prefs) = (t.path().join("config.yaml"), t.path().join("s/p.json"));
        assert!(first_run(&cfg, &prefs), "nothing there yet");
        Preferences::default().save(&prefs).unwrap();
        assert!(first_run(&cfg, &prefs), "preferences alone are no setup");
        Preferences {
            onboarding_seen: true,
            ..Default::default()
        }
        .save(&prefs)
        .unwrap();
        assert!(!first_run(&cfg, &prefs), "skipped");
        std::fs::remove_file(&prefs).unwrap();
        std::fs::write(&cfg, "sites: []\n").unwrap();
        assert!(!first_run(&cfg, &prefs), "an existing user");
        // An unreadable file is still an existing user's file.
        std::fs::write(&cfg, "nonsense").unwrap();
        assert!(!first_run(&cfg, &prefs));
    }

    #[test]
    fn devices_that_may_sleep_come_from_the_configuration() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("c.yaml");
        std::fs::write(&p, "sites:\n  - id: lab\n    name: Lab\n    devices:\n      - {name: gpu, availability: on_demand}\n      - name: jetson\n").unwrap();
        let (_, a) = read_config(&p);
        assert_eq!(a["lab/gpu"], Availability::OnDemand);
        assert_eq!(a["lab/jetson"], Availability::Always);
        assert!(read_config(&t.path().join("none")).1.is_empty());
    }
}
