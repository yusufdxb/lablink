//! First-launch setup, a full window instead of an empty one: welcome, find
//! devices, add them, verify who they are, what one can do with them, done.
//! It drives the same `lablink_setup::init` steps as `lablink init`, and the
//! same add and trust requests as the rest of the app; nothing is selected,
//! scanned or trusted until the person says so. Opened again with an
//! existing configuration it leaves that configuration alone.

use crate::app::{trust_ui, TrustPanel, TrustStep};
use crate::icons::Icon;
use crate::kit;
use crate::theme::semibold;
use crate::view::{self, Level};
use crate::worker::Cmd;
use eframe::egui::{self, RichText};
use lablink_core::config::NetworkConfig;
use lablink_core::model::{AuthState, DeviceStatus, DiscoveredHost, IdentityState, PortState};
use lablink_setup::ifaces::{self, LocalNetwork};
use lablink_setup::init::{InitOptions, Step, StepStatus};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Welcome,
    Find,
    Add,
    Verify,
    Connect,
    Done,
}

const LATER: &str = "Do this later";

impl Page {
    const ALL: [Page; 6] = [
        Page::Welcome,
        Page::Find,
        Page::Add,
        Page::Verify,
        Page::Connect,
        Page::Done,
    ];
    const NAMES: [&'static str; 6] = [
        "Welcome",
        "Find devices",
        "Add devices",
        "Verify",
        "Connect",
        "Done",
    ];
    fn index(self) -> usize {
        Page::ALL.iter().position(|p| *p == self).unwrap_or(0)
    }
}

/// What the app knows now, for the pages.
pub struct Live<'a> {
    pub devices: &'a [DeviceStatus],
    pub discovered: &'a [DiscoveredHost],
    pub searching: bool,
    pub search_error: Option<String>,
    /// What the last search did.
    pub report: Option<&'a lablink_core::model::DiscoverReport>,
    /// The background service answers.
    pub service: bool,
    pub site: Option<String>,
    /// Networks that may be scanned once, when the person asks for it.
    pub offers: Vec<crate::scan::Offer>,
}

/// The device being named, before it is added.
#[derive(Default)]
struct Adding {
    ip: String,
    name: String,
    username: String,
    busy: bool,
    error: Option<String>,
}

/// One detected network and the user's choices for it.
#[derive(Debug, Clone)]
pub struct Choice {
    pub net: LocalNetwork,
    pub selected: bool,
    pub scan: bool,
}

pub struct Wizard {
    pub page: Page,
    /// Name of the place being set up (the first site).
    pub site_name: String,
    pub choices: Vec<Choice>,
    pub manual_cidr: String,
    pub manual_error: Option<String>,
    pub manual: Vec<NetworkConfig>,
    pub service: bool,
    pub completions: bool,
    /// Tailscale is on this computer; whether to use its machines.
    has_tailscale: bool,
    pub tailscale: bool,
    pub running: bool,
    pub result: Option<Vec<Step>>,
    /// There is a configuration already: it is used, never changed here.
    configured: bool,
    adding: Option<Adding>,
    config_path: PathBuf,
    socket: PathBuf,
}

/// What the wizard asks the app to do.
pub enum Action {
    Apply(InitOptions),
    Discover,
    /// Ask every address of this network once.
    Scan(crate::scan::Offer),
    /// The add request ([`Cmd::Adopt`]).
    Adopt(Box<Cmd>),
    ByAddress,
    /// Read the identity of this device, to compare it.
    Verify(String),
    Trust(TrustStep),
    Login(String),
    /// Finished, and on to ROS Connect with this device.
    Ros(String),
    /// Finished or skipped.
    Close,
}

impl Wizard {
    pub fn new(config_path: PathBuf, socket: PathBuf) -> Self {
        Self::with_networks(config_path, socket, ifaces::detect())
    }

    pub fn with_networks(config_path: PathBuf, socket: PathBuf, nets: Vec<LocalNetwork>) -> Self {
        Self {
            page: Page::Welcome,
            site_name: String::new(),
            // Nothing is preselected: the user opts in to every network.
            choices: nets
                .into_iter()
                .map(|net| Choice {
                    net,
                    selected: false,
                    scan: false,
                })
                .collect(),
            manual_cidr: String::new(),
            manual_error: None,
            manual: Vec::new(),
            service: true,
            completions: true,
            has_tailscale: lablink_setup::init::has_tailscale(),
            tailscale: false,
            running: false,
            result: None,
            configured: !lablink_setup::init::needs_setup(&config_path),
            adding: None,
            config_path,
            socket,
        }
    }

    /// The networks the user chose, named after their interfaces.
    pub fn networks(&self) -> Vec<NetworkConfig> {
        let mut taken: Vec<String> = self.manual.iter().map(|n| n.name.clone()).collect();
        let mut out = Vec::new();
        for c in self.choices.iter().filter(|c| c.selected) {
            let name = ifaces::network_name(&c.net.interface, &taken);
            taken.push(name.clone());
            // Records the interface, gateway (and its MAC) and Wi-Fi name so
            // LabLink can recognize this site later. They grant nothing.
            out.push(
                c.net
                    .to_network_config(&name, c.scan && c.net.scan_allowed()),
            );
        }
        out.extend(self.manual.iter().cloned());
        out
    }

    /// `(id, name)` of the site being set up.
    pub fn site(&self) -> (String, String) {
        let name = self.site_name.trim();
        if name.is_empty() || !lablink_core::config::valid_display_name(name) {
            (
                lablink_core::config::DEFAULT_SITE_ID.into(),
                lablink_core::config::DEFAULT_SITE_NAME.into(),
            )
        } else {
            (
                lablink_core::config::site_id_from_name(name),
                name.to_string(),
            )
        }
    }

    pub fn options(&self) -> InitOptions {
        InitOptions {
            config_path: self.config_path.clone(),
            socket: self.socket.clone(),
            site: self.site(),
            networks: self.networks(),
            service: self.service,
            completions: self.completions,
            tailscale: self.tailscale,
            force: false,
        }
    }

    /// Add a typed CIDR as a passive network (scanning is a separate tick).
    pub fn add_manual(&mut self) {
        let text = self.manual_cidr.trim().to_string();
        match lablink_core::net::parse_cidr(&text) {
            Err(e) => self.manual_error = Some(e.to_string()),
            Ok(n) => {
                let cidr = n.to_string();
                if self.networks().iter().any(|x| x.cidr == cidr) {
                    self.manual_error = Some(format!("{cidr} is already in the list"));
                    return;
                }
                let taken: Vec<String> = self.networks().into_iter().map(|n| n.name).collect();
                self.manual.push(NetworkConfig::new(
                    &ifaces::network_name("net", &taken),
                    &cidr,
                    false,
                ));
                self.manual_cidr.clear();
                self.manual_error = None;
            }
        }
    }

    /// The setup ran. True when the service answers, so that looking for
    /// devices can start.
    pub fn finished(&mut self, steps: Vec<Step>) -> bool {
        self.running = false;
        let done = |name: &str| {
            steps
                .iter()
                .any(|s| s.name == name && s.status == StepStatus::Done)
        };
        self.configured = !steps
            .iter()
            .any(|s| s.name == "config" && s.status == StepStatus::Failed)
            && !steps.is_empty();
        let ready = self.configured && done("daemon");
        self.result = Some(steps);
        ready
    }

    /// The answer to an add request.
    pub fn adopted(&mut self, ip: &str, r: Result<String, String>) {
        let Some(a) = self.adding.as_mut().filter(|a| a.ip == ip) else {
            return;
        };
        match r {
            Ok(_) => self.adding = None,
            Err(e) => {
                a.busy = false;
                a.error = Some(e);
            }
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        live: &Live,
        trust: Option<&mut TrustPanel>,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        kit::page(ui, "wizard", 640.0, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("LabLink").font(semibold(16.0)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.page != Page::Done
                        && ui
                            .add_enabled(!self.running, kit::ghost("Skip setup").small())
                            .on_hover_text("You can open it again from Settings")
                            .clicked()
                    {
                        out.push(Action::Close);
                    }
                });
            });
            ui.add_space(12.0);
            kit::stepper(ui, &Page::NAMES, self.page.index());
            ui.add_space(18.0);
            match self.page {
                Page::Welcome => self.welcome(ui),
                Page::Find => self.find(ui, live, &mut out),
                Page::Add => self.add(ui, live, &mut out),
                Page::Verify => self.verify(ui, live, trust, &mut out),
                Page::Connect => self.connect(ui, live, &mut out),
                Page::Done => self.done(ui, live, &mut out),
            }
        });
        out
    }

    /// Back on the left, the way forward on the right.
    fn steps(&mut self, ui: &mut egui::Ui, next: &str) {
        ui.add_space(20.0);
        ui.horizontal(|ui| {
            let i = self.page.index();
            if ui.add_enabled(!self.running, kit::button("Back")).clicked() {
                self.page = Page::ALL[i.saturating_sub(1)];
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Leaving something out is possible, not encouraged.
                let b = if next == LATER {
                    kit::button(next)
                } else {
                    kit::primary(next)
                };
                if ui.add(b).clicked() {
                    self.page = Page::ALL[(i + 1).min(5)];
                }
            });
        });
    }

    fn head(ui: &mut egui::Ui, title: &str, about: &str) {
        let r = ui.add(egui::Label::new(RichText::new(title).font(semibold(26.0))).wrap());
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Heading, true, title));
        kit::muted(ui, about);
        ui.add_space(14.0);
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        Self::head(
            ui,
            "Welcome to LabLink",
            "Find your lab computers and robots, make sure each one is really yours, and connect by name, even when addresses change.",
        );
        kit::card(ui, |ui| {
            for (i, (icon, name, about)) in [
                (
                    Icon::Search,
                    "Find",
                    "LabLink looks only at networks you choose.",
                ),
                (
                    Icon::Shield,
                    "Verify",
                    "You confirm each device's identity once.",
                ),
                (
                    Icon::Terminal,
                    "Connect",
                    "Terminal, files and ROS, one click away.",
                ),
            ]
            .into_iter()
            .enumerate()
            {
                if i > 0 {
                    kit::divider(ui);
                }
                kit::row_head(ui, icon, name, about, |_| {});
            }
        });
        ui.add_space(16.0);
        if ui.add(kit::primary("Get started").full()).clicked() {
            self.page = Page::Find;
        }
        ui.add_space(2.0);
        ui.vertical_centered(|ui| {
            kit::small(ui, "Takes about two minutes. Nothing is scanned, installed on a device or trusted without your say.");
        });
    }

    fn find(&mut self, ui: &mut egui::Ui, live: &Live, out: &mut Vec<Action>) {
        if self.configured {
            self.found(ui, live, out);
            return;
        }
        Self::head(
            ui,
            "Where do you work?",
            "Name this place and choose the networks LabLink may look at. It recognizes the place later by itself.",
        );
        kit::card(ui, |ui| {
            kit::field(
                ui,
                "Name of this place",
                &mut self.site_name,
                "e.g. Robotics Lab",
            );
            if !self.site_name.trim().is_empty()
                && !lablink_core::config::valid_display_name(self.site_name.trim())
            {
                kit::status_line(ui, Level::Bad, "Use 1 to 64 ordinary characters.");
            }
        });
        kit::section(ui, "Networks");
        kit::card(ui, |ui| {
            if self.choices.is_empty() && self.manual.is_empty() {
                kit::muted(ui, "No network is connected right now. Connect to your lab network, or add one below.");
            }
            for (i, c) in self.choices.iter_mut().enumerate() {
                if i > 0 {
                    kit::divider(ui);
                }
                let what = format!("{} ({})", c.net.interface, c.net.kind.word());
                kit::toggle(ui, &mut c.selected, &c.net.cidr(), &what);
                match &c.net.scan_refusal {
                    _ if !c.selected => c.scan = false,
                    None => {
                        let text = format!(
                            "Also ping its {} addresses, to find quiet devices",
                            c.net.host_count()
                        );
                        kit::confirm(ui, &mut c.scan, &text);
                    }
                    Some(r) => {
                        c.scan = false;
                        kit::small(ui, format!("Listened to only: {r}"));
                    }
                }
            }
            for n in &self.manual {
                kit::divider(ui);
                kit::setting(ui, &n.cidr, "Added by you", |_| {});
            }
            kit::disclosure(ui, "wizard-other-net", "Add another network", false, |ui| {
                ui.horizontal(|ui| {
                    let w = ui.available_width() - 90.0;
                    kit::input(ui, &mut self.manual_cidr, "e.g. 192.168.50.0/24", w).widget_info(
                        || egui::WidgetInfo::labeled(egui::Role::TextInput, true, "Network"),
                    );
                    if ui.add(kit::button("Add")).clicked() {
                        self.add_manual();
                    }
                });
                if let Some(e) = &self.manual_error {
                    kit::status_line(ui, Level::Bad, e);
                }
            });
        });
        if self.has_tailscale {
            kit::section(ui, "From anywhere");
            kit::card(ui, |ui| {
                kit::toggle(
                    ui,
                    &mut self.tailscale,
                    "Use my Tailscale network",
                    "Lists its computers, also when you are elsewhere. You still verify each one before anything connects to it.",
                );
            });
        }
        kit::disclosure(ui, "wizard-service", "Service options", false, |ui| {
            kit::card(ui, |ui| {
                kit::toggle(
                    ui,
                    &mut self.service,
                    "Run LabLink in the background",
                    if cfg!(target_os = "macos") {
                        "A login item (launch agent) that runs as you; its log is in ~/Library/Logs/LabLink."
                    } else {
                        "Starts when you log in. Runs as you, without administrator rights."
                    },
                );
                kit::divider(ui);
                kit::toggle(
                    ui,
                    &mut self.completions,
                    "Tab completion for the lablink command",
                    if cfg!(target_os = "macos") {
                        "For the bash shell; macOS uses zsh unless you changed it."
                    } else {
                        "For the bash shell."
                    },
                );
                kit::small(
                    ui,
                    format!("Settings are saved in {}", self.config_path.display()),
                );
            });
        });
        if let Some(steps) = &self.result {
            step_problems(ui, steps);
        }
        ui.add_space(20.0);
        if self.running {
            kit::busy(ui, "Setting up LabLink\u{2026}");
            return;
        }
        let none = self.networks().is_empty() && !self.tailscale;
        ui.horizontal(|ui| {
            if ui.add(kit::button("Back")).clicked() {
                self.page = Page::Welcome;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let text = if none {
                    "Continue without a network"
                } else {
                    "Find devices"
                };
                if ui.add(kit::primary(text)).clicked() {
                    self.running = true;
                    self.result = None;
                    out.push(Action::Apply(self.options()));
                }
            });
        });
        if none {
            kit::small(ui, "Without a network LabLink cannot find devices by itself. You can still add one by its address, and add networks later under Sites.");
        }
    }

    /// The second half of "find": it is set up and looks, or has looked.
    fn found(&mut self, ui: &mut egui::Ui, live: &Live, out: &mut Vec<Action>) {
        let n = new_hosts(live).count();
        Self::head(
            ui,
            match (live.searching, n) {
                (true, _) => "Looking for devices",
                (_, 0) => "No new devices yet",
                _ => "Devices found",
            },
            "Make sure your devices are on and connected to the same network.",
        );
        if let Some(steps) = &self.result {
            step_problems(ui, steps);
        }
        if let Some(r) = live.report.filter(|_| !live.searching) {
            crate::scan::forbidden_notice(ui, r);
        }
        kit::card(ui, |ui| {
            if live.searching {
                kit::busy(ui, "This can take up to a minute\u{2026}");
            }
            if !live.service {
                kit::status_line(ui, Level::Warn, "The LabLink service does not answer yet.");
            }
            if let Some(e) = &live.search_error {
                kit::status_line(ui, Level::Bad, e);
            }
            for (i, h) in new_hosts(live).enumerate() {
                if i > 0 || live.searching {
                    kit::divider(ui);
                }
                let name = h.hostname.clone().unwrap_or_else(|| h.ip.clone());
                kit::row_head(ui, Icon::Device, &name, &h.ip, |_| {});
            }
            if n == 0 && !live.searching {
                kit::muted(
                    ui,
                    "You can look again, or add a device by its address in the next step.",
                );
            }
            ui.add_space(6.0);
            if !live.searching
                && ui
                    .add_enabled(live.service, kit::button("Look again").icon(Icon::Refresh))
                    .clicked()
            {
                out.push(Action::Discover);
            }
        });
        // Most computers say nothing until they are asked.
        let asked = live
            .report
            .map(crate::scan::scanned)
            .is_some_and(|s| !s.is_empty());
        if !live.searching && live.service && !asked {
            for o in &live.offers {
                kit::card(ui, |ui| {
                    kit::setting(
                        ui,
                        "Your device is not listed?",
                        &format!("Many computers are quiet. LabLink can ask all {} addresses of {} once.", o.hosts, o.cidr),
                        |ui| {
                            if ui.add(kit::button("Ask once").small()).clicked() {
                                out.push(Action::Scan(o.clone()));
                            }
                        },
                    );
                });
            }
        }
        self.steps(ui, "Continue");
    }

    fn add(&mut self, ui: &mut egui::Ui, live: &Live, out: &mut Vec<Action>) {
        Self::head(
            ui,
            "Add your devices",
            "Give each device a name you will recognize. You connect by this name from now on.",
        );
        let tracked: Vec<&DeviceStatus> = here(live).collect();
        if !tracked.is_empty() {
            kit::card(ui, |ui| {
                for (i, d) in tracked.iter().enumerate() {
                    if i > 0 {
                        kit::divider(ui);
                    }
                    let about = d.ip.clone().unwrap_or_default();
                    kit::row_head(
                        ui,
                        view::device_icon(d),
                        view::display_name(d),
                        &about,
                        |ui| {
                            if d.tailnet.is_some() {
                                kit::pill(ui, Level::Neutral, "On Tailscale");
                            } else {
                                kit::pill(ui, Level::Good, "Added");
                            }
                        },
                    );
                }
            });
        }
        let hosts: Vec<&DiscoveredHost> = new_hosts(live).collect();
        if !hosts.is_empty() {
            kit::section(ui, "Found on your network");
        }
        for h in &hosts {
            kit::card(ui, |ui| self.add_card(ui, h, live, out));
        }
        if hosts.is_empty() && tracked.is_empty() {
            kit::empty(
                ui,
                Icon::Search,
                "Nothing found yet",
                "Go back to look again, or enter the address of a device.",
                |_| {},
            );
        }
        ui.add_space(4.0);
        if ui
            .add_enabled(
                live.service,
                kit::button("Enter an address").icon(Icon::Plus),
            )
            .clicked()
        {
            out.push(Action::ByAddress);
        }
        let next = if tracked.is_empty() {
            LATER
        } else {
            "Continue"
        };
        self.steps(ui, next);
        // Added by address, a device is verified on the way.
        if self.page == Page::Verify
            && !tracked.is_empty()
            && tracked
                .iter()
                .all(|d| d.identity == IdentityState::Verified)
        {
            self.page = Page::Connect;
        }
    }

    fn add_card(
        &mut self,
        ui: &mut egui::Ui,
        h: &DiscoveredHost,
        live: &Live,
        out: &mut Vec<Action>,
    ) {
        let open = self.adding.as_ref().is_some_and(|a| a.ip == h.ip);
        let waiting = self.adding.as_ref().is_some_and(|a| a.busy);
        let name = h.hostname.clone().unwrap_or_else(|| h.ip.clone());
        kit::row_head(ui, Icon::Device, &name, &h.ip, |ui| {
            if !open && ui.add_enabled(!waiting, kit::button("Add")).clicked() {
                self.adding = Some(Adding {
                    ip: h.ip.clone(),
                    name: suggest(h),
                    ..Default::default()
                });
            }
        });
        let Some(a) = self.adding.as_mut().filter(|a| a.ip == h.ip) else {
            return;
        };
        ui.add_space(8.0);
        let ssh = h.ssh_port != PortState::Closed && h.ssh_port != PortState::Filtered;
        kit::field(ui, "Name", &mut a.name, "e.g. bench-robot");
        if ssh {
            kit::field(
                ui,
                "SSH username on the device",
                &mut a.username,
                "Optional",
            );
        }
        let site = h.site.clone().or_else(|| live.site.clone());
        let taken: Vec<String> = live
            .devices
            .iter()
            .filter(|d| Some(&d.site) == site.as_ref())
            .map(|d| d.name.clone())
            .collect();
        let form = crate::flow::AdoptForm {
            name: a.name.clone(),
            username: a.username.clone(),
            ssh,
            ..Default::default()
        };
        let err = form.error(&taken);
        if let Some(e) = err.as_ref().filter(|_| !a.name.is_empty()) {
            kit::status_line(ui, Level::Bad, e);
        }
        if let Some(e) = &a.error {
            kit::notice(ui, Level::Bad, e, false);
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(err.is_none() && !a.busy, kit::primary("Add device"))
                .clicked()
            {
                a.busy = true;
                a.error = None;
                let (label, username, profile, ssh) = form.request();
                out.push(Action::Adopt(Box::new(Cmd::Adopt {
                    ip: a.ip.clone(),
                    name: a.name.trim().to_string(),
                    label,
                    username,
                    profile,
                    ssh,
                    site,
                })));
            }
            if a.busy {
                ui.spinner();
            }
        });
    }

    fn verify(
        &mut self,
        ui: &mut egui::Ui,
        live: &Live,
        trust: Option<&mut TrustPanel>,
        out: &mut Vec<Action>,
    ) {
        Self::head(
            ui,
            "Verify who they are",
            "Every device has a unique fingerprint. Compare it once with what the device itself shows, and LabLink refuses impostors from then on.",
        );
        let list: Vec<&DeviceStatus> = here(live)
            .filter(|d| d.ssh_port != PortState::Disabled)
            .collect();
        if list.is_empty() {
            kit::empty(
                ui,
                Icon::Shield,
                "No device to verify yet",
                "Whenever you add a device, LabLink asks you to verify it.",
                |_| {},
            );
        }
        let mut trust = trust;
        let busy = trust.is_some();
        for d in &list {
            kit::card(ui, |ui| {
                let panel = trust.take_if(|p| p.device == d.id);
                let about = d.ip.clone().unwrap_or_default();
                kit::row_head(
                    ui,
                    view::device_icon(d),
                    view::display_name(d),
                    &about,
                    |ui| match d.identity {
                        IdentityState::Verified => {
                            kit::pill(ui, Level::Good, "Trusted");
                        }
                        IdentityState::Mismatch => {
                            kit::pill(ui, Level::Bad, "Identity changed");
                        }
                        _ => {
                            if panel.is_none()
                                && ui.add_enabled(!busy, kit::button("Verify")).clicked()
                            {
                                out.push(Action::Verify(d.id.clone()));
                            }
                        }
                    },
                );
                if let Some(p) = panel {
                    ui.add_space(8.0);
                    match trust_ui(ui, p) {
                        TrustStep::None => {}
                        step => out.push(Action::Trust(step)),
                    }
                }
            });
        }
        let all = list.iter().all(|d| d.identity == IdentityState::Verified);
        self.steps(ui, if all { "Continue" } else { LATER });
    }

    fn connect(&mut self, ui: &mut egui::Ui, live: &Live, out: &mut Vec<Action>) {
        Self::head(
            ui,
            "Ways to connect",
            "Everything goes through the identity you verified.",
        );
        kit::card(ui, |ui| {
            for (i, (icon, name, about)) in [
                (
                    Icon::Terminal,
                    "Terminal",
                    "Open an SSH session on the device.",
                ),
                (Icon::Folder, "Files", "Copy files both ways, side by side."),
                (
                    Icon::Ros,
                    "ROS Connect",
                    "Use a robot's topics on this computer.",
                ),
                (
                    Icon::Pulse,
                    "Health",
                    "Disk, temperature and GPU at a glance.",
                ),
            ]
            .into_iter()
            .enumerate()
            {
                if i > 0 {
                    kit::divider(ui);
                }
                kit::row_head(ui, icon, name, about, |_| {});
            }
        });
        kit::disclosure(
            ui,
            "wizard-ros",
            "How does ROS Connect reach a robot?",
            false,
            |ui| {
                kit::card(ui, |ui| {
                    kit::bullet(ui, "Directly over your network whenever that works. LabLink works this out for you.");
                    kit::bullet(ui, "Through your verified SSH connection when it does not. LabLink asks before it uses this relay.");
                    kit::bullet(ui, "The relay carries topics from the robot only. Sending commands to the robot is a separate permission.");
                });
            },
        );
        let login: Vec<&DeviceStatus> = here(live)
            .filter(|d| d.identity == IdentityState::Verified && d.ssh_port != PortState::Disabled)
            .collect();
        if !login.is_empty() {
            kit::section(ui, "SSH login");
            kit::card(ui, |ui| {
                for (i, d) in login.iter().enumerate() {
                    if i > 0 {
                        kit::divider(ui);
                    }
                    kit::row_head(
                        ui,
                        view::device_icon(d),
                        view::display_name(d),
                        "",
                        |ui| match d.ssh_auth {
                            AuthState::Ok => {
                                kit::pill(ui, Level::Good, "Login works");
                            }
                            AuthState::Failed => {
                                if ui.add(kit::button("Set up login")).clicked() {
                                    out.push(Action::Login(d.id.clone()));
                                }
                            }
                            _ => {
                                kit::pill(ui, Level::Neutral, "Checking");
                            }
                        },
                    );
                }
            });
        }
        self.steps(ui, "Continue");
    }

    fn done(&mut self, ui: &mut egui::Ui, live: &Live, out: &mut Vec<Action>) {
        ui.add_space(20.0);
        ui.vertical_centered(|ui| {
            kit::tile(ui, Icon::Check, 64.0);
            ui.add_space(12.0);
            ui.label(RichText::new("LabLink is ready").font(semibold(26.0)));
            let n = here(live).count();
            let v = here(live)
                .filter(|d| d.identity == IdentityState::Verified)
                .count();
            let text = match n {
                0 => "Add your first device whenever you like.".to_string(),
                1 => format!("1 device added, {v} verified."),
                n => format!("{n} devices added, {v} verified."),
            };
            kit::muted(ui, text);
        });
        ui.add_space(18.0);
        let ros = here(live).find(|d| {
            d.identity == IdentityState::Verified
                && d.ssh_auth == lablink_core::model::AuthState::Ok
        });
        if let Some(d) = ros {
            if ui
                .add(kit::primary("Use its ROS 2 topics").full())
                .clicked()
            {
                out.push(Action::Ros(d.id.clone()));
            }
            ui.add_space(4.0);
        }
        let b = if ros.is_some() {
            kit::button("Open LabLink")
        } else {
            kit::primary("Open LabLink")
        };
        if ui.add(b.full()).clicked() {
            out.push(Action::Close);
        }
        ui.add_space(2.0);
        ui.vertical_centered(|ui| {
            kit::small(ui, "You can open this setup again from Settings.");
        });
        if let Some(steps) = &self.result {
            ui.add_space(14.0);
            kit::disclosure(ui, "wizard-steps", "What was set up", false, |ui| {
                kit::card(ui, |ui| {
                    for s in steps {
                        kit::fact(ui, s.name, |ui| {
                            kit::status_line(ui, step_level(s), view::plain(s.status.word()));
                            kit::small(ui, &s.detail);
                        });
                    }
                });
            });
        }
    }
}

fn step_level(s: &Step) -> Level {
    match s.status {
        StepStatus::Done => Level::Good,
        StepStatus::Skipped => Level::Neutral,
        StepStatus::Failed => Level::Bad,
    }
}

fn step_problems(ui: &mut egui::Ui, steps: &[Step]) {
    for s in steps.iter().filter(|s| s.status == StepStatus::Failed) {
        kit::notice(
            ui,
            Level::Bad,
            &format!(
                "One part of the setup did not work ({}).{}{}",
                s.name,
                view::DETAILS,
                s.detail
            ),
            false,
        );
    }
}

/// Found devices that are not added yet.
fn new_hosts<'a>(live: &'a Live) -> impl Iterator<Item = &'a DiscoveredHost> {
    live.discovered
        .iter()
        .filter(|h| h.matched_device.is_none())
}

/// Added devices at the place the person is at.
fn here<'a>(live: &'a Live) -> impl Iterator<Item = &'a DeviceStatus> {
    live.devices
        .iter()
        .filter(|d| d.in_reach() && view::connected(d))
}

/// A valid name made of the hostname, or none.
fn suggest(h: &DiscoveredHost) -> String {
    let first = h
        .hostname
        .as_deref()
        .and_then(|n| n.split('.').next())
        .unwrap_or("");
    let name: String = first
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let name = name.trim_matches('-').to_string();
    if lablink_core::config::valid_name(&name) {
        name
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lablink_setup::ifaces::{classify, LinkKind};

    fn wiz() -> Wizard {
        let a = |s: &str| s.parse().unwrap();
        Wizard::with_networks(
            "/tmp/c.yaml".into(),
            "/tmp/s.sock".into(),
            vec![
                classify("wlan0", a("192.168.10.42"), 24, LinkKind::Wireless).unwrap(),
                classify("docker0", a("172.17.0.1"), 16, LinkKind::Virtual).unwrap(),
            ],
        )
    }

    #[test]
    fn nothing_is_selected_or_scanned_by_default() {
        let w = wiz();
        assert!(w.networks().is_empty());
        assert!(w.choices.iter().all(|c| !c.selected && !c.scan));
        assert!(w.options().networks.is_empty());
    }

    #[test]
    fn scanning_needs_both_ticks_and_an_allowed_range() {
        let mut w = wiz();
        w.choices[0].scan = true; // ticked scan but not "use": ignored
        assert!(w.networks().is_empty());
        w.choices[0].selected = true;
        w.choices[1].selected = true;
        w.choices[1].scan = true; // a /16 can never be scanned
        let n = w.networks();
        assert_eq!(n.len(), 2);
        assert_eq!(
            (n[0].cidr.as_str(), n[0].active_scan),
            ("192.168.10.0/24", true)
        );
        assert_eq!(
            (n[1].cidr.as_str(), n[1].active_scan),
            ("172.17.0.0/16", false)
        );
        assert_eq!(n[0].name, "wlan0");
    }

    #[test]
    fn manual_networks_are_validated_and_passive() {
        let mut w = wiz();
        w.manual_cidr = "192.168.50.7/24".into();
        w.add_manual();
        assert!(w.manual_error.as_deref().unwrap().contains("did you mean"));
        w.manual_cidr = "192.168.50.0/24".into();
        w.add_manual();
        assert_eq!(w.networks().len(), 1);
        assert!(!w.networks()[0].active_scan);
        w.manual_cidr = "192.168.50.0/24".into();
        w.add_manual();
        assert!(w.manual_error.is_some(), "duplicates refused");
        let (id, name) = w.site();
        assert_eq!((id.as_str(), name.as_str()), ("default", "Default"));
        let cfg = lablink_setup::init::build_config(&id, &name, &w.networks());
        cfg.validate().unwrap();
    }

    #[test]
    fn site_name_becomes_the_site() {
        let mut w = wiz();
        w.site_name = "  Makerspace ".into();
        assert_eq!(
            w.site(),
            ("makerspace".to_string(), "Makerspace".to_string())
        );
        assert_eq!(w.options().site.0, "makerspace");
        w.choices[0].selected = true;
        // A wireless network records its interface as a detection hint.
        assert_eq!(w.networks()[0].interface.as_deref(), Some("wlan0"));
    }

    fn steps(list: &[(&'static str, StepStatus)]) -> Vec<Step> {
        list.iter()
            .map(|(name, status)| Step {
                name,
                status: *status,
                detail: String::new(),
            })
            .collect()
    }

    /// Looking for devices starts by itself only after a setup the person
    /// asked for and that worked.
    #[test]
    fn searching_follows_a_working_setup_only() {
        use StepStatus::*;
        let mut w = wiz();
        w.running = true;
        assert!(!w.finished(steps(&[("config", Failed)])));
        assert!(!w.configured && !w.running);
        assert!(!w.finished(steps(&[("config", Done), ("daemon", Failed)])));
        assert!(w.configured, "the configuration was written");
        assert!(w.finished(steps(&[("config", Done), ("daemon", Done)])));
    }

    /// Opened again by someone who already uses LabLink, it goes straight to
    /// the devices and never asks for a setup that would touch the file.
    #[test]
    fn an_existing_configuration_is_left_alone() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("config.yaml");
        std::fs::write(&p, "sites: []\n").unwrap();
        let mut w = Wizard::with_networks(p.clone(), "/tmp/s.sock".into(), vec![]);
        assert!(w.configured);
        let live = Live {
            devices: &[],
            discovered: &[],
            searching: false,
            search_error: None,
            report: None,
            service: true,
            site: None,
            offers: vec![],
        };
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        for page in Page::ALL {
            w.page = page;
            let mut asked = vec![];
            let mut out = ctx.run_ui(Default::default(), |ui| asked = w.ui(ui, &live, None));
            out.textures_delta.clear();
            assert!(asked.is_empty(), "{page:?} acts by itself");
        }
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "sites: []\n");
    }

    #[test]
    fn suggested_names_are_valid_or_empty() {
        let host = |n: &str| -> DiscoveredHost {
            serde_json::from_value(serde_json::json!({"ip":"10.0.0.9","mac":null,"hostname":n,"network_name":null,"interface":null,"sources":[],"ssh_port":"open","fingerprints":[],"matched_device":null,"note":null,"first_seen_ms_ago":0,"last_seen_ms_ago":0})).unwrap()
        };
        assert_eq!(suggest(&host("Orin NX.local")), "orin-nx");
        assert_eq!(suggest(&host("--")), "");
    }
}
