//! Settings and Sites pages. Sites: create and rename sites, choose each
//! site's networks and active scanning, automatic detection, and the
//! detection signals (written to config.yaml after the same validation the
//! daemon applies). Settings: monitoring interval, history retention,
//! terminal preference, per-device runtime settings (sent to the daemon),
//! and the service.
//!
//! The config holds no secrets; the `ssh:` section (binary paths, extra
//! OpenSSH options) is advanced and stays YAML-only.

use crate::icons::Icon;
use crate::kit;
use crate::ros;
use crate::term;
use crate::view::{self, Level};
use crate::worker::UpdateReport;
use eframe::egui;
use lablink_core::config::{Config, DeviceConfig, NetworkConfig, SiteConfig};
use lablink_core::model::{DeviceStatus, PortState};
use lablink_core::profile::Profile;
use lablink_core::protocol::DeviceChanges;
use lablink_core::site::SitesReport;
use lablink_ros::transport::Mode;
use lablink_setup::ifaces::{self, LocalNetwork};
use lablink_setup::service::ServiceStatus;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Editable runtime settings of one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEdit {
    pub label: String,
    pub username: String,
    pub monitoring: bool,
    pub profile: Option<Profile>,
    pub ssh: bool,
}

impl DeviceEdit {
    pub fn from_status(d: &DeviceStatus) -> Self {
        Self {
            label: d.label.clone().unwrap_or_default(),
            username: d.username.clone().unwrap_or_default(),
            monitoring: d.monitoring,
            profile: d.profile,
            ssh: d.ssh_port != PortState::Disabled,
        }
    }

    /// Only what changed; `None` when nothing did.
    pub fn changes(&self, from: &DeviceEdit) -> Option<DeviceChanges> {
        let c = DeviceChanges {
            label: (self.label != from.label).then(|| self.label.trim().to_string()),
            username: (self.username != from.username).then(|| self.username.trim().to_string()),
            monitoring: (self.monitoring != from.monitoring).then_some(self.monitoring),
            profile: (self.profile != from.profile).then(|| {
                self.profile
                    .map(|p| p.as_str().to_string())
                    .unwrap_or_default()
            }),
            ssh: (self.ssh != from.ssh).then_some(self.ssh),
            ..Default::default()
        };
        (c != DeviceChanges::default()).then_some(c)
    }
}

/// The entry of the device `site/name` in the configuration file, if it is
/// one of those: devices adopted from discovery are not.
fn configured<'a>(cfg: &'a mut Config, id: &str) -> Option<&'a mut DeviceConfig> {
    let (site, name) = id.split_once('/')?;
    let s = cfg.sites.iter_mut().find(|s| s.id == site)?;
    s.devices.iter_mut().find(|d| d.name == name)
}

pub enum Action {
    Save(Box<Config>),
    Service(&'static str),
    RefreshService,
    ApplyDevice(String, DeviceChanges),
    Reload,
    /// Ask the daemon for the current detection signals.
    RefreshSites,
    CheckUpdate,
    HoldUpdates(bool),
    /// The official installer, in a terminal (it may ask for a password).
    InstallUpdate,
    /// Open the setup again.
    Wizard,
}

/// Settings of the app itself, kept outside the configuration file, and
/// what the page shows about the installation.
pub struct General {
    pub appearance: String,
    pub ros: bool,
    /// The mode of robots that have none of their own; `None` until read.
    pub ros_mode: Option<Option<Mode>>,
    /// The daemon that answers, `None` while none does.
    pub daemon: Option<String>,
    pub update_busy: bool,
    pub update: Option<Result<UpdateReport, String>>,
}

pub struct Settings {
    pub path: PathBuf,
    pub orig: Config,
    pub edit: Config,
    pub terminal: String,
    pub load_error: Option<String>,
    pub message: Option<(bool, String)>,
    pub saving: bool,
    pub service: Option<ServiceStatus>,
    pub service_busy: bool,
    pub detected: Vec<LocalNetwork>,
    pub new_cidr: String,
    pub devices: BTreeMap<String, DeviceEdit>,
    /// Site `new_cidr` was typed for.
    pub site_ix: usize,
    pub new_site: String,
    has_tailscale: bool,
}

impl Settings {
    pub fn load(path: PathBuf) -> Self {
        let (cfg, err) = match lablink_setup::configfile::load_or_default(&path) {
            Ok(c) => (c, None),
            Err(e) => (Config::default(), Some(e)),
        };
        Self {
            terminal: cfg.preferences.terminal.clone().unwrap_or_default(),
            path,
            orig: cfg.clone(),
            edit: cfg,
            load_error: err,
            message: None,
            saving: false,
            service: None,
            service_busy: false,
            detected: ifaces::detect(),
            new_cidr: String::new(),
            devices: BTreeMap::new(),
            site_ix: 0,
            new_site: String::new(),
            has_tailscale: lablink_setup::init::has_tailscale(),
        }
    }

    /// The config that would be written, and every validation problem.
    pub fn candidate(&self) -> (Config, Vec<String>) {
        let mut c = self.edit.clone();
        let t = self.terminal.trim();
        c.preferences.terminal = (!t.is_empty()).then(|| t.to_string());
        let errs = match c.validate() {
            Ok(()) => vec![],
            Err(lablink_core::config::ConfigError::Invalid(v)) => v,
            Err(e) => vec![e.to_string()],
        };
        (c, errs)
    }

    pub fn dirty(&self) -> bool {
        self.candidate().0 != self.orig
    }

    /// Add a network to site `ix`; scanning only if asked and allowed by
    /// the same rule the daemon enforces. An attached network also records
    /// its detection hints (interface, gateway and its MAC, Wi-Fi name).
    pub fn add_network(
        &mut self,
        ix: usize,
        cidr: &str,
        local: Option<&LocalNetwork>,
        scan: bool,
    ) -> Result<(), String> {
        let max = self.edit.daemon.max_scan_hosts;
        let site = self.edit.sites.get_mut(ix).ok_or("create a site first")?;
        let net = lablink_core::net::parse_cidr(cidr.trim()).map_err(|e| e.to_string())?;
        let cidr = net.to_string();
        if site.networks.iter().any(|n| n.cidr == cidr) {
            return Err(format!("{cidr} is already allowed at {}", site.name));
        }
        if scan {
            lablink_core::net::validate_scan_range(&cidr, max)
                .map_err(|e| format!("active scanning refused: {e}"))?;
        }
        let taken: Vec<String> = site.networks.iter().map(|n| n.name.clone()).collect();
        let name = ifaces::network_name(local.map_or("net", |l| l.interface.as_str()), &taken);
        site.networks.push(match local {
            Some(l) if l.cidr() == cidr => l.to_network_config(&name, scan),
            _ => NetworkConfig::new(&name, &cidr, scan),
        });
        Ok(())
    }

    /// Create a site from the name box.
    pub fn add_site(&mut self) -> Result<(), String> {
        let name = self.new_site.trim().to_string();
        if !lablink_core::config::valid_display_name(&name) {
            return Err("a site name is 1-64 printable characters".into());
        }
        if self
            .edit
            .sites
            .iter()
            .any(|s| s.name.trim().eq_ignore_ascii_case(&name))
        {
            return Err(format!("there is already a site called '{name}'"));
        }
        let base = lablink_core::config::site_id_from_name(&name);
        let mut id = base.clone();
        let mut n = 2;
        while self.edit.site(&id).is_some() {
            id = format!("{base}-{n}");
            n += 1;
        }
        self.edit.sites.push(SiteConfig::new(&id, &name));
        self.site_ix = self.edit.sites.len() - 1;
        self.new_site.clear();
        Ok(())
    }

    pub fn saved(&mut self, r: Result<String, String>) {
        self.saving = false;
        match r {
            Ok(m) => {
                self.orig = self.candidate().0;
                self.message = Some((true, m));
            }
            Err(e) => self.message = Some((false, e)),
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        general: &mut General,
        live: &[DeviceStatus],
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        kit::page(ui, "settings", 760.0, |ui| {
            kit::header(ui, "Settings", "", |_| {});
            general_card(ui, general);
            if self.load_failed(ui, &mut actions) {
                self.service_card(ui, &mut actions);
                updates_card(ui, general, &mut actions);
                return;
            }
            kit::section(ui, "Terminal");
            kit::card(ui, |ui| self.terminal_choice(ui));
            kit::section(ui, "Monitoring");
            kit::card(ui, |ui| self.monitoring(ui));
            self.save_row(ui, &mut actions);
            kit::section(ui, "Background service");
            self.service_card(ui, &mut actions);
            kit::section(ui, "Updates");
            updates_card(ui, general, &mut actions);
            kit::section(ui, "Devices");
            self.devices_card(ui, live, &mut actions);
            if self.edit.sites != self.orig.sites {
                self.save_row(ui, &mut actions);
            }
            kit::section(ui, "Setup");
            kit::card(ui, |ui| {
                kit::setting(
                    ui,
                    "Guided setup",
                    "Walk through finding, naming and verifying devices again. Your devices and trust are kept.",
                    |ui| {
                        if ui.add(kit::button("Open setup")).clicked() {
                            actions.push(Action::Wizard);
                        }
                    },
                );
            });
            kit::disclosure(ui, "about", "About and configuration file", false, |ui| {
                kit::card(ui, |ui| {
                    kit::fact_text(ui, "App", crate::version_line());
                    kit::fact_text(
                        ui,
                        "Service",
                        general.daemon.as_deref().unwrap_or("Not running"),
                    );
                    kit::fact_mono(ui, "Configuration", self.path.display().to_string());
                    kit::small(ui, "The file stays editable by hand and is checked before use. Saving here rewrites it without comments and keeps the previous file as a backup.");
                });
            });
        });
        actions
    }

    /// The file cannot be read: said, and nothing offered that would
    /// overwrite it.
    fn load_failed(&self, ui: &mut egui::Ui, actions: &mut Vec<Action>) -> bool {
        let Some(e) = &self.load_error else {
            return false;
        };
        kit::notice(
            ui,
            Level::Bad,
            &format!(
                "LabLink cannot use its configuration file, so it cannot be changed here. Correct {}, then reload.{}{e}",
                self.path.display(),
                view::DETAILS
            ),
            false,
        );
        if ui.add(kit::button("Reload").icon(Icon::Refresh)).clicked() {
            actions.push(Action::Reload);
        }
        true
    }

    /// Save and discard, shown when there is something to save (both pages).
    fn save_row(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let (_, errs) = self.candidate();
        for e in &errs {
            kit::notice(ui, Level::Bad, e, false);
        }
        if self.dirty() || self.saving {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let can = errs.is_empty() && !self.saving;
                if ui.add_enabled(can, kit::primary("Save changes")).clicked() {
                    self.saving = true;
                    self.message = None;
                    actions.push(Action::Save(Box::new(self.candidate().0)));
                }
                if ui
                    .add_enabled(!self.saving, kit::button("Discard"))
                    .clicked()
                {
                    self.edit = self.orig.clone();
                    self.terminal = self.orig.preferences.terminal.clone().unwrap_or_default();
                }
                if self.saving {
                    kit::busy(ui, "Saving and restarting the service\u{2026}");
                }
            });
        }
        if let Some((ok, m)) = &self.message {
            kit::notice(ui, if *ok { Level::Good } else { Level::Bad }, m, false);
        }
    }

    /// The Sites page: create, rename, networks, scanning, detection.
    pub fn sites_ui(
        &mut self,
        ui: &mut egui::Ui,
        report: Option<&SitesReport>,
        tailnets: &[lablink_core::model::TailnetStatus],
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        kit::page(ui, "sites", 860.0, |ui| {
            kit::header(
                ui,
                "Sites",
                "A site is a place you work at. LabLink recognizes it and checks only its devices.",
                |_| {},
            );
            if self.load_failed(ui, &mut actions) {
                return;
            }
            if self.site_ix >= self.edit.sites.len() {
                self.site_ix = 0;
            }
            if self.edit.sites.is_empty() {
                kit::empty(
                    ui,
                    Icon::Pin,
                    "No site yet",
                    "Create one below, then choose the networks LabLink may use there.",
                    |_| {},
                );
            }
            for si in 0..self.edit.sites.len() {
                let live =
                    report.and_then(|r| r.sites.iter().find(|x| x.id == self.edit.sites[si].id));
                let new = report.is_some() && live.is_none();
                kit::card(ui, |ui| self.site_card(ui, si, live, new));
            }
            self.tailscale_card(ui, tailnets);
            self.save_row(ui, &mut actions);
            kit::section(ui, "New site");
            kit::card(ui, |ui| {
                ui.horizontal(|ui| {
                    let w = ui.available_width() - 110.0;
                    kit::input(ui, &mut self.new_site, "e.g. Makerspace", w).widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::Role::TextInput,
                            true,
                            "Name of the new site",
                        )
                    });
                    let named = !self.new_site.trim().is_empty();
                    if ui.add_enabled(named, kit::button("Create")).clicked() {
                        if let Err(e) = self.add_site() {
                            self.message = Some((false, e));
                        }
                    }
                });
            });
            if let Some(r) = report {
                kit::disclosure(ui, "signals", "What this computer sees now", false, |ui| {
                    kit::card(ui, |ui| {
                        for (name, list) in [
                            ("Networks", &r.signals.attached),
                            ("Gateways", &r.signals.gateways),
                            ("Wi-Fi", &r.signals.ssids),
                        ] {
                            if !list.is_empty() {
                                kit::fact_mono(ui, name, list.join("\n"));
                            }
                        }
                        if ui.add(kit::button("Refresh").small()).clicked() {
                            actions.push(Action::RefreshSites);
                        }
                    });
                });
            }
        });
        actions
    }

    /// Networks that reach the same machines from every place.
    fn tailscale_card(&mut self, ui: &mut egui::Ui, live: &[lablink_core::model::TailnetStatus]) {
        if self.edit.tailnets.is_empty() && !self.has_tailscale {
            return;
        }
        kit::section(ui, "Tailscale");
        kit::card(ui, |ui| {
            // Another `tailscaled` is set up by hand and only shown.
            let mut own = self.edit.tailnets.iter().any(|t| t.socket.is_none());
            if self.has_tailscale || own {
                let was = own;
                kit::toggle(
                    ui,
                    &mut own,
                    "Use my Tailscale network",
                    "Lists its computers and reaches them from anywhere, not only at a site. You still verify each one first.",
                );
                if own && !was {
                    // The one that was there keeps its name and settings.
                    let old = self.orig.tailnets.iter().find(|t| t.socket.is_none());
                    match old.cloned() {
                        Some(t) => self.edit.tailnets.insert(0, t),
                        None => self.edit.use_tailscale(),
                    }
                } else if was && !own {
                    self.edit.tailnets.retain(|t| t.socket.is_some());
                }
            }
            for t in live
                .iter()
                .filter(|t| self.edit.tailnets.iter().any(|c| c.id == t.id))
            {
                kit::divider(ui);
                let up = t.state == lablink_core::model::TailnetState::Connected;
                let on = t.peers.iter().filter(|p| p.online == Some(true)).count();
                let about = match (&t.error, up) {
                    (Some(e), false) => e.clone(),
                    _ => format!("{on} of {} machines online", t.peers.len()),
                };
                kit::setting(ui, &t.name, &about, |ui| {
                    if up {
                        kit::pill(ui, Level::Good, "Connected");
                    } else {
                        kit::pill(ui, Level::Warn, "Not connected");
                    }
                });
            }
        });
    }

    fn site_card(
        &mut self,
        ui: &mut egui::Ui,
        si: usize,
        live: Option<&lablink_core::site::SiteStatus>,
        new: bool,
    ) {
        use lablink_core::site::SiteState;
        let max = self.edit.daemon.max_scan_hosts;
        let mut remove = None;
        let site = &mut self.edit.sites[si];
        kit::row_head(ui, Icon::Pin, &site.name, &site.id, |ui| {
            let (word, level) = match live.map(|l| l.state) {
                Some(SiteState::Active) => ("You are here", Level::Good),
                Some(SiteState::Away) => ("Away", Level::Neutral),
                Some(SiteState::Unknown) => ("Not confirmed", Level::Warn),
                None if new => ("Not saved yet", Level::Neutral),
                None => return,
            };
            kit::pill(ui, level, word);
        });
        ui.add_space(8.0);
        ui.label(kit::strong("Networks"));
        if site.networks.is_empty() {
            kit::small(ui, "None yet. LabLink looks only at networks you add.");
        }
        for (ni, n) in site.networks.iter_mut().enumerate() {
            let allowed = lablink_core::net::validate_scan_range(&n.cidr, max).is_ok();
            let mut hints = vec![n.cidr.clone()];
            if let Some(i) = &n.interface {
                hints.push(i.clone());
            }
            if let Some(x) = &n.ssid {
                hints.push(format!("Wi-Fi \"{x}\""));
            }
            if n.gateway_mac.is_some() || n.gateway.is_some() {
                hints.push("recognized by its gateway".into());
            }
            ui.horizontal_wrapped(|ui| {
                // Grows with its text: a name is never cut.
                ui.add(
                    egui::TextEdit::singleline(&mut n.name)
                        .clip_text(false)
                        .margin(egui::Margin::symmetric(12, 8))
                        .desired_width(110.0)
                        .min_size(egui::vec2(134.0, 0.0)),
                )
                .widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::TextInput, true, "Network name")
                });
                let c = crate::theme::pal(ui).muted;
                ui.label(
                    egui::RichText::new(hints.join("  \u{b7}  "))
                        .size(12.5)
                        .color(c),
                );
            });
            ui.horizontal(|ui| {
                ui.add_enabled_ui(allowed || n.active_scan, |ui| {
                    kit::switch(
                        ui,
                        &mut n.active_scan,
                        &format!("Scan {} in the background", n.cidr),
                    );
                });
                kit::small(
                    ui,
                    if allowed {
                        "Scan in the background"
                    } else {
                        "Too large or not private: never scanned"
                    },
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if kit::icon_button(ui, Icon::Trash, &format!("Remove network {}", n.cidr))
                        .clicked()
                    {
                        remove = Some(ni);
                    }
                });
            });
            kit::divider(ui);
        }
        if let Some(ni) = remove {
            site.networks.remove(ni);
        }
        kit::disclosure(ui, ("add-net", si), "Add a network", false, |ui| {
            self.add_network_ui(ui, si)
        });
        kit::disclosure(ui, ("site-more", si), "Name and detection", new, |ui| {
            let site = &mut self.edit.sites[si];
            kit::field(ui, "Name", &mut site.name, "");
            kit::toggle(
                ui,
                &mut site.auto_detect,
                "Recognize this site automatically",
                "From its networks, gateway and Wi-Fi. This never changes which devices are trusted.",
            );
            if let Some(l) = live {
                kit::fact_text(
                    ui,
                    "Now",
                    format!(
                        "{} (confidence {}){}",
                        view::plain(l.state.as_str()),
                        l.confidence.as_str(),
                        l.scan
                            .as_ref()
                            .map(|w| format!("; scanning paused: {w}"))
                            .unwrap_or_default()
                    ),
                );
                for e in &l.evidence {
                    kit::fact_text(ui, &format!("{:?} signal", e.strength), &e.detail);
                }
            }
        });
    }

    fn add_network_ui(&mut self, ui: &mut egui::Ui, ix: usize) {
        let unlisted: Vec<LocalNetwork> = self
            .detected
            .iter()
            .filter(|d| {
                !self.edit.sites[ix]
                    .networks
                    .iter()
                    .any(|n| n.cidr == d.cidr())
            })
            .cloned()
            .collect();
        if !unlisted.is_empty() {
            kit::small(ui, "Connected to this computer now");
        }
        for d in unlisted {
            kit::setting(
                ui,
                &d.cidr(),
                &format!("{} ({})", d.interface, d.kind.word()),
                |ui| {
                    if ui.add(kit::button("Add").small()).clicked() {
                        if let Err(e) = self.add_network(ix, &d.cidr(), Some(&d), false) {
                            self.message = Some((false, e));
                        }
                    }
                },
            );
        }
        // One text box for all sites; it belongs to the one typed in last.
        let mut text = if self.site_ix == ix {
            self.new_cidr.clone()
        } else {
            String::new()
        };
        ui.horizontal(|ui| {
            let w = ui.available_width() - 90.0;
            let r = kit::input(ui, &mut text, "Another network, e.g. 192.168.50.0/24", w);
            r.widget_info(|| {
                egui::WidgetInfo::labeled(egui::Role::TextInput, true, "Network to add")
            });
            if r.changed() {
                self.site_ix = ix;
                self.new_cidr = text.clone();
            }
            if ui
                .add_enabled(!text.trim().is_empty(), kit::button("Add"))
                .clicked()
            {
                let local = self
                    .detected
                    .iter()
                    .find(|d| d.cidr() == text.trim())
                    .cloned();
                match self.add_network(ix, &text, local.as_ref(), false) {
                    Ok(()) => {
                        self.new_cidr.clear();
                        self.message = None;
                    }
                    Err(e) => self.message = Some((false, e)),
                }
            }
        });
        kit::small(ui, "A new network is only listened to. Background scanning pings every address; it is a separate switch, limited to small private networks this computer is connected to, and only runs while you are at the site.");
    }

    fn monitoring(&mut self, ui: &mut egui::Ui) {
        let d = &mut self.edit.daemon;
        kit::setting(
            ui,
            "Check devices every",
            "A light check whether each one answers.",
            |ui| {
                ui.add(
                    egui::DragValue::new(&mut d.check_interval_s)
                        .range(1..=3600)
                        .suffix(" s"),
                );
            },
        );
        kit::divider(ui);
        kit::setting(
            ui,
            "Scan allowed networks every",
            "0: only at start, when the network changes and when you press Discover.",
            |ui| {
                ui.add(
                    egui::DragValue::new(&mut d.scan_interval_s)
                        .range(0..=86_400)
                        .suffix(" s"),
                );
            },
        );
        kit::divider(ui);
        kit::setting(
            ui,
            "Keep activity",
            "How many events are remembered.",
            |ui| {
                ui.add(
                    egui::DragValue::new(&mut d.history_retention)
                        .range(100..=1_000_000)
                        .suffix(" events"),
                );
            },
        );
        // Keep dependent limits consistent with the interval.
        d.offline_backoff_max_s = d.offline_backoff_max_s.max(d.check_interval_s);
        d.port_check_interval_s = d.port_check_interval_s.max(d.check_interval_s);
        d.via_check_interval_s = d.via_check_interval_s.max(d.check_interval_s);
    }

    fn terminal_choice(&mut self, ui: &mut egui::Ui) {
        kit::setting(
            ui,
            "Terminal for SSH sessions",
            if cfg!(target_os = "macos") {
                "Automatic is Terminal. SSH setup uses the same one."
            } else {
                "Automatic uses your system's choice."
            },
            |ui| {
                let shown = if self.terminal.trim().is_empty() {
                    "Automatic".to_string()
                } else {
                    self.terminal.clone()
                };
                kit::combo_name(
                    kit::combo("terminal")
                        .selected_text(shown)
                        .width(180.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.terminal, String::new(), "Automatic");
                            for t in term::installed_terminals() {
                                ui.selectable_value(&mut self.terminal, t.to_string(), t);
                            }
                        }),
                    "Terminal for SSH sessions",
                );
            },
        );
        // macOS runs only Terminal or iTerm, both in the list above.
        if !cfg!(target_os = "macos") {
            kit::disclosure(ui, "terminal-other", "Use another program", false, |ui| {
                kit::field(ui, "Program", &mut self.terminal, "Automatic");
            });
        }
    }

    fn devices_card(
        &mut self,
        ui: &mut egui::Ui,
        live: &[DeviceStatus],
        actions: &mut Vec<Action>,
    ) {
        if live.is_empty() {
            kit::card(ui, |ui| kit::muted(ui, "No devices yet."));
            return;
        }
        kit::card(ui, |ui| {
            for (i, d) in live.iter().enumerate() {
                if i > 0 {
                    kit::divider(ui);
                }
                let base = DeviceEdit::from_status(d);
                let e = self
                    .devices
                    .entry(d.id.clone())
                    .or_insert_with(|| base.clone());
                let name = if d.site_name.is_empty() {
                    view::display_name(d).to_string()
                } else {
                    format!("{}  \u{b7}  {}", view::display_name(d), d.site_name)
                };
                let mut apply = None;
                kit::disclosure(ui, ("set-dev", &d.id), &name, false, |ui| {
                    crate::app::device_form(ui, e, true);
                    kit::small(ui, "Whether LabLink logs in can only be changed for devices added from discovery.");
                    if let Some(c) = configured(&mut self.edit, &d.id) {
                        kit::setting(ui, "SSH port", "Usually 22.", |ui| {
                            ui.add(egui::DragValue::new(&mut c.ssh_port).range(1..=u16::MAX));
                        });
                    }
                    ui.add_space(4.0);
                    let c = e.changes(&base);
                    if ui
                        .add_enabled(c.is_some(), kit::primary("Save device").small())
                        .clicked()
                    {
                        apply = c;
                    }
                });
                if let Some(c) = apply {
                    actions.push(Action::ApplyDevice(d.id.clone(), c));
                    self.devices.remove(&d.id);
                } else if e.changes(&base).is_none() {
                    // Follow the daemon while untouched.
                    *e = base;
                }
            }
        });
    }

    fn service_card(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        kit::card(ui, |ui| {
            let Some(s) = &self.service else {
                kit::busy(ui, "Checking\u{2026}");
                return;
            };
            let (word, level) = if !s.systemd {
                ("Not available", Level::Warn)
            } else if s.unit.is_none() {
                ("Not installed", Level::Warn)
            } else if s.is_active() {
                ("Running", Level::Good)
            } else {
                ("Stopped", Level::Bad)
            };
            let busy = self.service_busy;
            kit::setting(
                ui,
                "LabLink service",
                if cfg!(target_os = "macos") {
                    "Watches your devices. A login item (launch agent) that runs as you; its log is in ~/Library/Logs/LabLink."
                } else {
                    "Watches your devices. Runs as you, without administrator rights."
                },
                |ui| {
                    kit::pill(ui, level, word);
                    if busy {
                        ui.spinner();
                    }
                },
            );
            kit::divider(ui);
            if !s.systemd {
                kit::small(ui, crate::view::service_unmanaged());
            } else if s.unit.is_none() {
                if ui
                    .add_enabled(!busy, kit::primary("Install and start"))
                    .clicked()
                {
                    actions.push(Action::Service("install"));
                }
            } else {
                let mut autostart = s.is_enabled();
                ui.add_enabled_ui(!busy, |ui| {
                    if kit::toggle(ui, &mut autostart, "Start when you log in", "") {
                        actions.push(Action::Service(if autostart {
                            "enable"
                        } else {
                            "disable"
                        }));
                    }
                });
                ui.horizontal(|ui| {
                    if s.is_active() {
                        if ui
                            .add_enabled(!busy, kit::button("Restart").small())
                            .clicked()
                        {
                            actions.push(Action::Service("restart"));
                        }
                        if ui.add_enabled(!busy, kit::button("Stop").small()).clicked() {
                            actions.push(Action::Service("stop"));
                        }
                    } else if ui
                        .add_enabled(!busy, kit::button("Start").small())
                        .clicked()
                    {
                        actions.push(Action::Service("start"));
                    }
                });
            }
            kit::disclosure(ui, "service-details", "Technical details", false, |ui| {
                kit::small(ui, crate::view::service_summary(s));
                if let Some(m) = &s.last_message {
                    kit::code_block(ui, m);
                }
                if ui.add(kit::button("Refresh").small()).clicked() {
                    actions.push(Action::RefreshService);
                }
            });
        });
    }
}

fn general_card(ui: &mut egui::Ui, g: &mut General) {
    kit::section(ui, "General");
    kit::card(ui, |ui| {
        kit::setting(ui, "Appearance", "", |ui| {
            // The stored names are older than the labels.
            let all = [
                ("True Black", "Dark"),
                ("Light", "Light"),
                ("System Default", "System"),
            ];
            let mut at = all.iter().position(|a| a.0 == g.appearance).unwrap_or(0);
            let options: Vec<(usize, &str)> =
                all.iter().enumerate().map(|(i, a)| (i, a.1)).collect();
            if kit::segmented(ui, &mut at, &options) {
                g.appearance = all[at].0.to_string();
            }
        });
        kit::divider(ui);
        kit::toggle(
            ui,
            &mut g.ros,
            "ROS Connect",
            "Show ROS Connect. It needs no ROS installation, and nothing runs until you connect a robot.",
        );
        if let Some(mode) = g.ros_mode.as_mut().filter(|_| g.ros) {
            kit::divider(ui);
            kit::setting(
                ui,
                "How robots are connected",
                "For every robot without a mode of its own. Only the secure relay limits what this computer sends to a robot.",
                |ui| {
                    let name = |m: Option<Mode>| ros::mode_name(m.unwrap_or(Mode::Auto));
                    kit::combo_name(kit::combo("ros-default-mode")
                        .selected_text(name(*mode))
                        .width(190.0)
                        .show_ui(ui, |ui| {
                            for m in [None, Some(Mode::Dds), Some(Mode::Relay)] {
                                ui.selectable_value(mode, m, name(m));
                            }
                        }), "Connection mode for all robots");
                },
            );
        }
    });
}

fn updates_card(ui: &mut egui::Ui, g: &General, actions: &mut Vec<Action>) {
    kit::card(ui, |ui| {
        let found = g.update.as_ref().and_then(|r| r.as_ref().ok());
        let about = found.map_or_else(
            || "LabLink looks for updates only when you ask.".to_string(),
            |r| r.text.clone(),
        );
        kit::setting(
            ui,
            &format!("LabLink {}", lablink_core::VERSION),
            &about,
            |ui| {
                if g.update_busy {
                    ui.spinner();
                } else if found.is_some_and(|r| r.available && !r.held) && cfg!(target_os = "linux")
                {
                    if ui
                    .add(kit::primary("Install update"))
                    .on_hover_text("Runs the official installer in a terminal. It may ask for your password there.")
                    .clicked()
                {
                    actions.push(Action::InstallUpdate);
                }
                } else if ui.add(kit::button("Check for updates")).clicked() {
                    actions.push(Action::CheckUpdate);
                }
            },
        );
        if let Some(Err(e)) = &g.update {
            kit::notice(ui, Level::Bad, e, false);
        }
        if let Some(r) = found {
            kit::divider(ui);
            let mut held = r.held;
            ui.add_enabled_ui(!g.update_busy, |ui| {
                if kit::toggle(
                    ui,
                    &mut held,
                    "Stay on this version",
                    "Neither this app nor the installer updates LabLink until you turn this off.",
                ) {
                    actions.push(Action::HoldUpdates(held));
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_of_a_configured_device_can_be_changed() {
        let mut c = Config::parse(
            "sites:\n  - id: lab\n    name: Lab\n    devices:\n      - name: go2\n",
            "test",
        )
        .unwrap();
        configured(&mut c, "lab/go2").unwrap().ssh_port = 2222;
        assert_eq!(c.sites[0].devices[0].ssh_port, 2222);
        assert!(c.validate().is_ok());
        for other in ["lab/adopted", "home/go2", "go2"] {
            assert!(configured(&mut c, other).is_none(), "{other}");
        }
    }

    /// Issue #65: "bench-lan" was cut to "benc" on the Sites tab. Each name is
    /// tried alone, because a long one widens the column for the others.
    #[test]
    fn sites_tab_shows_whole_network_names_in_a_usable_field() {
        fn visit(
            shape: &egui::Shape,
            clip: egui::Rect,
            f: &mut impl FnMut(&egui::Shape, egui::Rect),
        ) {
            match shape {
                egui::Shape::Vec(v) => v.iter().for_each(|s| visit(s, clip, f)),
                s => f(s, clip),
            }
        }
        for name in [
            "x",
            "bench-lan",
            "a-much-longer-network-name-in-the-workshop",
        ] {
            let mut s = settings(&format!(
                "networks:\n  - name: {name}\n    cidr: 10.9.0.0/24\n"
            ));
            let ctx = egui::Context::default();
            let mut frame = || {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1120.0, 720.0),
                    )),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| drop(s.sites_ui(ui, None, &[])));
                // No painter here, so the font texture updates are discarded.
                out.textures_delta.clear();
                out.shapes
            };
            // The grid settles its column widths over the first frames.
            for _ in 0..4 {
                frame();
            }
            let (mut texts, mut boxes) = (Vec::new(), Vec::new());
            for c in frame() {
                visit(&c.shape, c.clip_rect, &mut |s, clip| match s {
                    egui::Shape::Text(t) if t.galley.text() == name => {
                        texts.push((t.visual_bounding_rect(), clip));
                    }
                    egui::Shape::Rect(r) => boxes.push(r.rect),
                    _ => {}
                });
            }
            assert_eq!(texts.len(), 1, "{name} is drawn once");
            let (text, clip) = texts[0];
            let visible = text.intersect(clip).width();
            assert!(
                visible >= text.width() - 0.5,
                "{name} is cut: {visible} of {} points visible",
                text.width()
            );
            // The field is the smallest box around the text.
            let field = boxes
                .iter()
                .filter(|b| b.contains_rect(text))
                .map(|b| b.width())
                .fold(f32::INFINITY, f32::min);
            assert!(
                (108.0..440.0).contains(&field),
                "{name}: field is {field} points wide"
            );
        }
    }

    fn settings(yaml: &str) -> Settings {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.yaml");
        std::fs::write(&p, yaml).unwrap();
        let s = Settings::load(p);
        drop(dir);
        s
    }

    #[test]
    fn edits_are_validated_before_saving() {
        let mut s = settings("networks:\n  - name: lab\n    cidr: 192.168.50.0/24\n");
        assert!(!s.dirty());
        assert_eq!(s.edit.sites[0].id, "default", "single-site file migrated");
        s.edit.sites[0].networks[0].active_scan = true;
        assert!(s.dirty());
        assert!(s.candidate().1.is_empty());
        // A public range can be added passively but never scanned.
        assert!(s
            .add_network(0, "8.8.8.0/24", None, true)
            .unwrap_err()
            .contains("refused"));
        let local = ifaces::classify(
            "eth1",
            "10.0.3.4".parse().unwrap(),
            16,
            ifaces::LinkKind::Wired,
        )
        .unwrap();
        s.add_network(0, "10.0.0.0/16", Some(&local), false)
            .unwrap();
        assert_eq!(s.edit.sites[0].networks[1].name, "eth1");
        assert_eq!(
            s.edit.sites[0].networks[1].interface.as_deref(),
            Some("eth1")
        );
        assert!(
            s.add_network(0, "10.0.0.0/16", None, false).is_err(),
            "duplicate"
        );
        // Invalid edits surface the validator's message.
        s.edit.sites[0].networks[1].active_scan = true;
        assert!(s
            .candidate()
            .1
            .iter()
            .any(|e| e.contains("active_scan refused")));
        s.edit.sites[0].networks[1].active_scan = false;
        // A second site; the same subnet may exist at both sites.
        s.new_site = "Site Beta".into();
        s.add_site().unwrap();
        assert_eq!(s.edit.sites[1].id, "site-beta");
        s.add_network(1, "192.168.50.0/24", None, true).unwrap();
        assert!(s.candidate().1.is_empty(), "{:?}", s.candidate().1);
        s.new_site = "site beta".into();
        assert!(s.add_site().is_err(), "names are unique");
        s.terminal = "xterm -e".into();
        assert!(s.candidate().1.iter().any(|e| e.contains("terminal")));
        s.terminal = "kitty".into();
        let (c, errs) = s.candidate();
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(c.preferences.terminal.as_deref(), Some("kitty"));
    }

    #[test]
    fn device_edits_send_only_changes() {
        let mut d = crate::view::tests_support::dev();
        d.profile = None;
        let base = DeviceEdit::from_status(&d);
        assert_eq!(base.changes(&base), None);
        let mut e = base.clone();
        e.profile = Some(Profile::Jetson);
        e.label = " Bench ".into();
        let c = e.changes(&base).unwrap();
        assert_eq!(c.profile.as_deref(), Some("jetson"));
        assert_eq!(c.label.as_deref(), Some("Bench"));
        assert_eq!((c.username, c.monitoring, c.ssh), (None, None, None));
        e.profile = None;
        e.ssh = false;
        let c = e.changes(&base).unwrap();
        assert_eq!(c.ssh, Some(false));
        assert_eq!(c.profile, None);
    }

    #[test]
    fn unreadable_config_is_reported_not_overwritten() {
        let s = settings("daemon:\n  nonsense: 1\n");
        assert!(s.load_error.is_some());
    }
}
