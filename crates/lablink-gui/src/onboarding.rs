//! GUI SSH onboarding. No password widget, terminal capture or shell commands.
use crate::icons::Icon;
use crate::view::Level;
use crate::{kit, term};
use eframe::egui;
use lablink_core::client::{Client, ClientError};
use lablink_core::model::{DiscoveredHost, TrustReport};
use lablink_core::protocol::ErrorCode;
use lablink_core::protocol::{DeviceChanges, Request};
use lablink_core::site::{SiteState, SiteStatus};
use lablink_setup::manual;
use lablink_setup::onboarding::{self as setup, Plan, Progress, Session};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Details,
    Finding,
    Identity,
    Pinning,
    Key,
    Authentication,
    Testing,
    Name,
    Saving,
    Done,
}

enum Event {
    Adopted(String),
    Preview(Result<TrustReport, String>),
    Pinned(Result<TrustReport, String>),
    Progress(Progress),
    TerminalDone(Progress, Option<PathBuf>),
    /// The terminal never ran the helper; the text says why.
    TerminalFailed(String),
    Saved(Result<(), String>),
}

pub struct Onboarding {
    pub page: Page,
    pub ip: String,
    /// As typed; the usual one when empty.
    pub port: String,
    pub username: String,
    pub site: Option<String>,
    device: Option<String>,
    /// The address discovery reported, while the wizard was opened from a
    /// discovered host.
    discovered_ip: Option<String>,
    preview: Option<TrustReport>,
    pub verified: bool,
    pub identity: String,
    pub create_key: bool,
    pub consent: bool,
    pub friendly: String,
    pub error: Option<String>,
    /// What this computer lacks to set up any SSH login.
    missing: Option<String>,
    tx: mpsc::Sender<Event>,
    rx: mpsc::Receiver<Event>,
    cancel: Arc<AtomicBool>,
    finished: bool,
}
impl Drop for Onboarding {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}
impl Onboarding {
    pub fn new(host: Option<&DiscoveredHost>, site: Option<String>) -> Self {
        let (tx, rx) = mpsc::channel();
        let identity = setup::existing_identity();
        Self {
            page: Page::Details,
            ip: host.map(|h| h.ip.clone()).unwrap_or_default(),
            port: String::new(),
            username: String::new(),
            site,
            device: host.and_then(|h| h.matched_device.clone()),
            discovered_ip: host.map(|h| h.ip.clone()),
            preview: None,
            verified: false,
            create_key: identity.is_none(),
            identity: identity
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            consent: false,
            friendly: String::new(),
            error: None,
            missing: missing_openssh(),
            tx,
            rx,
            cancel: Arc::new(AtomicBool::new(false)),
            finished: false,
        }
    }
    pub fn for_device(device: &lablink_core::model::DeviceStatus) -> Self {
        let mut w = Self::new(None, Some(device.site.clone()));
        w.ip = device.ip.clone().unwrap_or_default();
        w.device = Some(device.id.clone());
        w.username = device.username.clone().unwrap_or_default();
        w
    }
    /// True while the address is still the one discovery reported. Such an
    /// address is adopted through discovery, so the checks for typed
    /// addresses (which refuse loopback, for example) do not apply; once the
    /// person retypes it, it is validated like any typed address.
    fn address_from_discovery(&self) -> bool {
        self.discovered_ip.as_deref() == Some(self.ip.trim())
    }
    fn details_error(&self, sites: &[SiteStatus]) -> Option<String> {
        if let Some(e) = missing_tailscale(self.ip.trim()) {
            return Some(e);
        }
        if self.device.is_none() && !self.address_from_discovery() {
            if let Err(e) = manual::Target::parse(&self.ip) {
                return Some(e);
            }
        }
        if let Err(e) = manual::parse_port(&self.port) {
            return Some(e);
        }
        if !lablink_core::config::valid_username(self.username.trim()) {
            return Some("Enter the device's SSH login username.".into());
        }
        // A known device is reached where the daemon reaches it, which
        // refuses one that is away; the site matters for finding a new one.
        if self.device.is_none()
            && !sites
                .iter()
                .any(|s| Some(&s.id) == self.site.as_ref() && s.state == SiteState::Active)
        {
            return Some(
                "Select the active site for this network. Away sites cannot be onboarded here."
                    .into(),
            );
        }
        None
    }
    fn prepare(&mut self, socket: PathBuf, config: PathBuf, ctx: egui::Context) {
        self.error = None;
        self.page = Page::Finding;
        self.verified = false;
        let (ip, port, username, site, device, known) = (
            self.ip.trim().to_string(),
            manual::parse_port(&self.port).unwrap_or(22),
            self.username.trim().to_string(),
            self.site.clone().unwrap(),
            self.device.clone(),
            self.device.is_some() || self.address_from_discovery(),
        );
        let tx = self.tx.clone();
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            let c = Client::new(socket).with_timeout(Duration::from_secs(150));
            let r = (|| -> Result<TrustReport, String> {
                // Re-check live site state rather than trusting the GUI's cache.
                let sites: lablink_core::site::SitesReport =
                    c.call_typed(&Request::Sites).map_err(|e| e.to_string())?;
                if device.is_none()
                    && !sites
                        .sites
                        .iter()
                        .any(|s| s.id == site && s.state == SiteState::Active)
                {
                    return Err(
                        "This site is no longer active. Select the site for the current network."
                            .into(),
                    );
                }
                let id = if let Some(id) = device {
                    if id.split_once('/').map(|p| p.0) != Some(&site) {
                        return Err("This device belongs to a different site. Its trust and credentials were kept.".into());
                    }
                    id
                } else if let Some(t) = routed_target(&c, &ip, port, known)? {
                    // Not on a directly attached network, or with SSH where
                    // discovery does not look: it becomes a configured device.
                    let to = Address { target: t, port };
                    add_configured(&c, &config, &site, &to, &username, &cancel, |id| {
                        let _ = tx.send(Event::Adopted(id.to_string()));
                        ctx.request_repaint();
                    })?
                } else {
                    let list = c.call(&Request::Discovered).map_err(|e| e.to_string())?;
                    let hosts: Vec<DiscoveredHost> =
                        serde_json::from_value(list["discovered"].clone())
                            .map_err(|_| "Could not read discovered devices.")?;
                    let h = hosts.iter().find(|h| h.ip == ip).ok_or(
                        "No device answered at this address. Check that it is on and connected to this network, then retry.",
                    )?;
                    if h.site.as_ref().is_some_and(|s| s != &site) {
                        return Err(
                            "The device was discovered at another site. Select the correct site."
                                .into(),
                        );
                    }
                    if let Some(id) = &h.matched_device {
                        if id.split_once('/').map(|p| p.0) != Some(&site) {
                            return Err("This device is already tracked at another site.".into());
                        }
                        id.clone()
                    } else {
                        // A logical identifier is allocated before authentication;
                        // the user chooses the friendly display name after success.
                        let name = format!("device-{}", ip.replace(['.', ':'], "-"));
                        let d: lablink_core::model::DeviceStatus = c
                            .call_typed(&Request::Adopt {
                                ip: ip.clone(),
                                name,
                                label: None,
                                username: Some(username.clone()),
                                profile: None,
                                ssh: Some(true),
                                site: Some(site.clone()),
                            })
                            .map_err(|e| e.to_string())?;
                        d.id
                    }
                };
                let _ = tx.send(Event::Adopted(id.clone()));
                ctx.request_repaint();
                c.call(&Request::Set {
                    device: id.clone(),
                    changes: DeviceChanges {
                        username: Some(username),
                        ..Default::default()
                    },
                })
                .map_err(|e| e.to_string())?;
                c.call_typed(&Request::Trust {
                    device: id,
                    confirm: None,
                    replace: false,
                })
                .map_err(|e| e.to_string())
            })();
            let _ = tx.send(Event::Preview(r));
            ctx.request_repaint();
        });
    }
    fn pin(&mut self, socket: PathBuf, ctx: egui::Context) {
        let Some(p) = self
            .preview
            .as_ref()
            .filter(|p| can_confirm(p, self.verified))
        else {
            return;
        };
        self.page = Page::Pinning;
        self.error = None;
        let request = Request::Trust {
            device: p.device.clone(),
            confirm: Some(p.scanned.iter().map(|k| k.fingerprint.clone()).collect()),
            replace: false,
        };
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let r = Client::new(socket)
                .call_typed(&request)
                .map_err(|e| e.to_string());
            let _ = tx.send(Event::Pinned(r));
            ctx.request_repaint();
        });
    }
    fn authenticate(&mut self, socket: PathBuf, preferred: Option<&str>, ctx: egui::Context) {
        let Some(p) = self
            .preview
            .as_ref()
            .filter(|p| can_confirm(p, self.verified))
        else {
            return;
        };
        let plan = Plan {
            device: p.device.clone(),
            username: self.username.trim().to_string(),
            fingerprints: p.scanned.iter().map(|k| k.fingerprint.clone()).collect(),
            identity: (!self.create_key).then(|| PathBuf::from(self.identity.trim())),
            generate_consent: self.create_key && self.consent,
        };
        let r = (|| {
            let session = Session::new(&plan)?;
            let terminal = term::onboarding_terminal(preferred)?;
            let binary = term::onboarding_binary()?;
            let launch = if cfg!(target_os = "macos") {
                Launch::MacApp(binary, socket)
            } else {
                Launch::Child(term::onboarding_command(
                    &terminal,
                    &binary,
                    &socket,
                    session.path(),
                )?)
            };
            Ok::<_, String>((session, terminal, launch))
        })();
        let (session, terminal, launch) = match r {
            Ok(r) => r,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        let tx = self.tx.clone();
        self.page = Page::Authentication;
        self.error = None;
        std::thread::spawn(move || {
            let report = |p| {
                let _ = tx.send(Event::Progress(p));
                ctx.request_repaint();
            };
            let outcome = match launch {
                Launch::Child(cmd) => run_terminal(cmd, &terminal, &session, &cancel, report),
                Launch::MacApp(binary, socket) => {
                    run_mac_terminal(&terminal, &binary, &socket, &session, &cancel, report)
                }
            };
            let done = match outcome {
                Ok(p) => Event::TerminalDone(p, setup::generated_identity(session.path())),
                Err(e) => Event::TerminalFailed(e),
            };
            let _ = tx.send(done);
            ctx.request_repaint();
        });
    }
    fn events(&mut self) {
        while let Ok(e) = self.rx.try_recv() {
            match e {
                Event::Adopted(id) => {
                    self.device = Some(id);
                }
                Event::Preview(r) => match r {
                    Ok(p) => {
                        self.preview = Some(p);
                        self.page = Page::Identity;
                    }
                    Err(e) => {
                        self.error = Some(e);
                        self.page = Page::Details;
                    }
                },
                Event::Pinned(r) => match r {
                    Ok(_) => self.page = Page::Key,
                    Err(e) => {
                        self.error = Some(e);
                        self.verified = false;
                        self.page = Page::Identity;
                    }
                },
                Event::Progress(Progress::Testing) if self.page == Page::Authentication => {
                    self.page = Page::Testing
                }
                Event::Progress(_) => {}
                Event::TerminalDone(p, path) => {
                    if let Some(path) = path {
                        self.identity = path.display().to_string();
                        self.create_key = false;
                        self.consent = false;
                    }
                    if p == Progress::Connected {
                        self.page = Page::Name;
                    } else {
                        self.page = Page::Key;
                        self.error = Some(p.message().into());
                    }
                }
                Event::TerminalFailed(e) => {
                    self.page = Page::Key;
                    self.error = Some(e);
                }
                Event::Saved(r) => match r {
                    Ok(()) => {
                        self.page = Page::Done;
                        self.finished = true;
                    }
                    Err(e) => {
                        self.page = Page::Name;
                        self.error = Some(e);
                    }
                },
            }
        }
    }
    /// Returns true on close; callers refresh device status afterwards.
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        socket: &std::path::Path,
        config: &std::path::Path,
        sites: &[SiteStatus],
        terminal: Option<&str>,
    ) -> bool {
        self.events();
        let mut close = false;
        kit::modal(ctx, "ssh_onboarding", 540.0, |ui| {
            let current = match self.page {
                Page::Details | Page::Finding => 0,
                Page::Identity | Page::Pinning => 1,
                Page::Key | Page::Authentication => 2,
                Page::Testing => 3,
                _ => 4,
            };
            kit::stepper(
                ui,
                &["Device", "Identity", "Login", "Test", "Name"],
                current,
            );
            if let Some(e) = &self.error {
                kit::notice(ui, Level::Bad, e, false);
                ui.add_space(6.0);
            }
            match self.page {
                Page::Details => self.details_page(ui, ctx, socket, config, sites, &mut close),
                Page::Identity => self.identity_page(ui, ctx, socket, &mut close),
                Page::Key => self.key_page(ui, ctx, socket, terminal, &mut close),
                Page::Authentication | Page::Testing => self.waiting_page(ui),
                Page::Name => self.name_page(ui, ctx, socket, &mut close),
                Page::Done => {
                    kit::modal_title(
                        ui,
                        &format!("{} is connected", self.friendly),
                        "Open a terminal, copy files or connect ROS from its page.",
                    );
                    kit::small(
                        ui,
                        format!("Reference: {}", self.device.as_deref().unwrap_or("")),
                    );
                    kit::modal_actions(ui, |ui| {
                        close |= ui.add(kit::primary("Done")).clicked();
                    });
                }
                _ => {
                    let (title, text) = match self.page {
                        Page::Finding => ("Finding the device", "Reading its identity\u{2026}"),
                        Page::Pinning => (
                            "Saving its identity",
                            "Checking again that it is the one you approved\u{2026}",
                        ),
                        _ => ("Saving", "Almost done\u{2026}"),
                    };
                    kit::modal_title(ui, title, "");
                    kit::busy(ui, text);
                    if self.page != Page::Saving {
                        kit::modal_actions(ui, |ui| {
                            close |= ui.add(kit::button("Cancel")).clicked();
                        });
                    }
                }
            }
            if self.device.is_some() && !self.finished {
                ui.add_space(6.0);
                kit::small(
                    ui,
                    "If you stop here, the device stays in your list and you can continue later.",
                );
            }
        });
        close
    }

    fn details_page(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        socket: &std::path::Path,
        config: &std::path::Path,
        sites: &[SiteStatus],
        close: &mut bool,
    ) {
        kit::modal_title(
            ui,
            "Connect a device",
            "Where is it, and who do you log in as?",
        );
        ui.add_enabled_ui(self.device.is_none(), |ui| {
            kit::field(
                ui,
                "Address or hostname",
                &mut self.ip,
                "192.168.1.20 or robot.local",
            );
        });
        // A device that is there already has its port under Settings.
        if self.device.is_none() {
            kit::field(
                ui,
                "SSH port",
                &mut self.port,
                "22, unless the device uses another",
            );
        }
        kit::field(
            ui,
            "SSH username",
            &mut self.username,
            "Your account on the device",
        );
        let active = sites
            .iter()
            .filter(|s| s.state == SiteState::Active)
            .count();
        // One active site needs no question.
        if active != 1 || self.site.is_none() {
            let shown = sites
                .iter()
                .find(|s| Some(&s.id) == self.site.as_ref())
                .map_or("Choose a site", |s| s.name.as_str());
            kit::setting(ui, "Site", "", |ui| {
                kit::combo_name(
                    kit::combo("ssh_site")
                        .selected_text(shown)
                        .width(200.0)
                        .show_ui(ui, |ui| {
                            for s in sites {
                                let can = s.state == SiteState::Active && self.device.is_none();
                                ui.add_enabled_ui(can, |ui| {
                                    ui.selectable_value(
                                        &mut self.site,
                                        Some(s.id.clone()),
                                        &s.name,
                                    );
                                });
                            }
                        }),
                    "Site",
                );
            });
        }
        let missing = self.missing.clone();
        if let Some(e) = &missing {
            kit::status_line(ui, Level::Bad, e);
        }
        let err = self.details_error(sites).or(missing.clone());
        if let Some(e) = &err {
            // Not yet filled in is no mistake.
            if missing.is_none() && !self.ip.trim().is_empty() && !self.username.trim().is_empty() {
                kit::status_line(ui, Level::Warn, e);
            }
        }
        kit::disclosure(ui, "onboarding-how", "What happens next", false, |ui| {
            kit::small(ui, "A device on this network is found directly. A hostname, Tailscale name or other routed address is added to the configuration and checked from here. Nothing is scanned.");
        });
        kit::modal_actions(ui, |ui| {
            if ui
                .add_enabled(err.is_none(), kit::primary("Continue"))
                .clicked()
            {
                self.prepare(socket.to_path_buf(), config.to_path_buf(), ctx.clone());
            }
            *close |= ui.add(kit::button("Cancel")).clicked();
        });
    }

    fn identity_page(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        socket: &std::path::Path,
        close: &mut bool,
    ) {
        let Some(p) = &self.preview else { return };
        kit::modal_title(
            ui,
            "Is this really your device?",
            "Compare the fingerprint below with the one the device itself shows. They must match exactly.",
        );
        for k in &p.scanned {
            kit::small(ui, format!("{} at {}", k.key_type, p.ip));
            kit::code_block(ui, &k.fingerprint);
        }
        kit::disclosure(
            ui,
            "onboarding-fingerprint",
            "How to see it on the device",
            false,
            |ui| {
                kit::small(
                    ui,
                    "On the device's own screen, or in a session you already trust, run:",
                );
                kit::code_block(ui, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
                kit::small(ui, "For other key types, use their matching host public-key files. A fingerprint shown only here does not prove who the device is.");
            },
        );
        if pins_conflict(p) {
            kit::notice(ui, Level::Bad, "Security stop: this is not the identity you trusted before. It cannot be replaced here. Open the device and review its identity.", false);
        }
        ui.add_space(4.0);
        kit::confirm(
            ui,
            &mut self.verified,
            "I compared every fingerprint above with the device itself.",
        );
        let can = can_confirm(p, self.verified);
        kit::modal_actions(ui, |ui| {
            if ui
                .add_enabled(can, kit::primary("Trust this device").icon(Icon::Shield))
                .clicked()
            {
                self.pin(socket.to_path_buf(), ctx.clone());
            }
            *close |= ui.add(kit::button("Cancel")).clicked();
        });
    }

    fn key_page(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        socket: &std::path::Path,
        terminal: Option<&str>,
        close: &mut bool,
    ) {
        kit::modal_title(
            ui,
            "Set up your login",
            "With an SSH key you log in without a password. A terminal opens and asks for your password once. LabLink never sees or stores it.",
        );
        if kit::choice(ui, !self.create_key, "Use my existing key", &self.identity) {
            self.create_key = false;
        }
        if kit::choice(
            ui,
            self.create_key,
            "Create a new key",
            "In a new private folder inside ~/.ssh. Your other keys stay as they are.",
        ) {
            self.create_key = true;
        }
        if self.create_key {
            ui.add_space(4.0);
            kit::confirm(
                ui,
                &mut self.consent,
                "Create the key. The terminal asks for an optional passphrase.",
            );
        } else {
            kit::disclosure(
                ui,
                "onboarding-key",
                "Use another key file",
                self.identity.is_empty(),
                |ui| {
                    kit::field(ui, "Private key", &mut self.identity, "~/.ssh/id_ed25519");
                    kit::small(ui, "Its .pub file must be beside it.");
                },
            );
        }
        kit::modal_actions(ui, |ui| {
            let can = !self.create_key || self.consent;
            if ui
                .add_enabled(can, kit::primary("Open terminal").icon(Icon::Terminal))
                .clicked()
            {
                self.authenticate(socket.to_path_buf(), terminal, ctx.clone());
            }
            if ui.add(kit::button("Back")).clicked() {
                self.page = Page::Details;
                self.error = None;
                self.verified = false;
            }
            *close |= ui.add(kit::ghost("Later")).clicked();
        });
    }

    fn waiting_page(&mut self, ui: &mut egui::Ui) {
        let testing = self.page == Page::Testing;
        kit::modal_title(
            ui,
            if testing {
                "Testing the login"
            } else {
                "Continue in the terminal"
            },
            "Keep the terminal open until the test has finished.",
        );
        kit::busy(
            ui,
            if testing {
                Progress::Testing.message()
            } else {
                Progress::Configuring.message()
            },
        );
        kit::modal_actions(ui, |ui| {
            if ui.add(kit::button("Cancel")).clicked() {
                self.cancel.store(true, Ordering::Release);
            }
        });
    }

    fn name_page(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        socket: &std::path::Path,
        close: &mut bool,
    ) {
        kit::modal_title(ui, "The login works", "What do you call this device?");
        kit::field(ui, "Name", &mut self.friendly, "e.g. Bench robot");
        let valid = lablink_core::config::valid_display_name(self.friendly.trim());
        kit::modal_actions(ui, |ui| {
            if ui.add_enabled(valid, kit::primary("Save device")).clicked() {
                self.page = Page::Saving;
                self.error = None;
                let tx = self.tx.clone();
                let c = Client::new(socket);
                let ctx = ctx.clone();
                let device = self.device.clone().unwrap();
                let label = self.friendly.trim().to_string();
                std::thread::spawn(move || {
                    let changes = DeviceChanges {
                        label: Some(label),
                        ..Default::default()
                    };
                    let r = c
                        .call(&Request::Set { device, changes })
                        .map(|_| ())
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Event::Saved(r));
                    ctx.request_repaint();
                });
            }
            *close |= ui.add(kit::ghost("Later")).clicked();
        });
    }
}

/// The OpenSSH programs the setup runs. ROS is never needed for it.
fn missing_openssh() -> Option<String> {
    let tool = ["ssh", "ssh-keygen", "ssh-copy-id"]
        .into_iter()
        .find(|t| lablink_core::program::find(t).is_err())?;
    let how = if cfg!(target_os = "macos") {
        "It is part of macOS: check that /usr/bin is in PATH."
    } else {
        "Install the OpenSSH client."
    };
    Some(format!("OpenSSH's {tool} was not found. {how}"))
}

/// A Tailscale name on a Mac without Tailscale cannot be reached.
fn missing_tailscale(address: &str) -> Option<String> {
    let needed = cfg!(target_os = "macos")
        && address.trim_end_matches('.').ends_with(".ts.net")
        && !std::path::Path::new("/Applications/Tailscale.app").exists()
        && lablink_core::program::find("tailscale").is_err();
    needed.then(|| {
        "This is a Tailscale name, and the Tailscale app is not in Applications. Install and connect it, or enter the device's IP address.".into()
    })
}

pub fn pins_conflict(p: &TrustReport) -> bool {
    !p.pinned_before.is_empty()
        && p.scanned.iter().any(|k| {
            !p.pinned_before
                .iter()
                .any(|old| old.fingerprint == k.fingerprint)
        })
}
/// `Some(target)` when the typed address cannot be discovered from this
/// computer (a hostname, IPv6, or an IPv4 address outside every directly
/// attached network) or has SSH on a port of its own, which discovery does not
/// look at; `None` when discovery found or can look for it.
fn routed_target(
    c: &Client,
    input: &str,
    port: u16,
    known: bool,
) -> Result<Option<manual::Target>, String> {
    if known && port == 22 {
        return Ok(None);
    }
    let t = manual::Target::parse(input)?;
    match &t {
        manual::Target::Host(h) => {
            manual::resolve(h).map_err(|e| format!(
                "Couldn't find an address for {h}. Check the spelling and that the device is on; for a Tailscale name, check that Tailscale is running on this computer. You can also enter the device's IP address instead.\n\nTechnical details: {e}"
            ))?;
            Ok(Some(t))
        }
        manual::Target::Ip(std::net::IpAddr::V6(_)) => Ok(Some(t)),
        manual::Target::Ip(_) if port != 22 => Ok(Some(t)),
        manual::Target::Ip(std::net::IpAddr::V4(v4)) => {
            match c.call(&Request::Discover {
                scan_cidr: Some(format!("{v4}/32")),
            }) {
                Ok(_) => Ok(None),
                // Refused = not inside an attached private network, so
                // discovery cannot see it; it is reached by routing instead.
                Err(ClientError::Api(e)) if e.code == ErrorCode::Refused => Ok(Some(t)),
                Err(e) => Err(e.to_string()),
            }
        }
    }
}

/// Where a device's SSH server is.
struct Address {
    target: manual::Target,
    port: u16,
}

/// Add `to` to the site's configuration, restart the daemon so it monitors
/// it, and wait until LabLink has an address for it. `added` runs as soon as
/// the entry is saved so a later failure keeps the progress.
fn add_configured(
    c: &Client,
    config: &std::path::Path,
    site: &str,
    to: &Address,
    username: &str,
    cancel: &AtomicBool,
    added: impl Fn(&str),
) -> Result<String, String> {
    // Skip names the daemon already uses at this site (adopted devices are
    // not in the file).
    let t = &to.target;
    let base = manual::suggest_name(t);
    let mut name = base.clone();
    for i in 2..100 {
        if c.call(&Request::Inspect {
            device: format!("{site}/{name}"),
        })
        .is_err()
        {
            break;
        }
        name = format!("{base}-{i}");
    }
    let mut id = String::new();
    lablink_setup::configfile::update(config, |cfg| {
        let n = manual::free_name(cfg, site, &name);
        id = manual::add_to_config(cfg, site, &n, t, to.port, username)?;
        Ok(())
    })?;
    added(&id);
    let restart = lablink_setup::service::restart_if_active();
    if !restart.starts_with("restarted") {
        return Err(format!(
            "Added {id} to the configuration, but {restart}. It appears once LabLink restarts."
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline && !cancel.load(Ordering::Acquire) {
        if let Ok(d) = c.call_typed::<lablink_core::model::DeviceDetail>(&Request::Inspect {
            device: id.clone(),
        }) {
            if d.status.ip.is_some() {
                return Ok(id);
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(format!(
        "Added {id}, but LabLink can't reach {} from this computer yet. Check that the device is on and reachable (for a Tailscale name, that Tailscale is connected on both computers), then select Continue to retry.",
        t.display()
    ))
}

pub fn can_confirm(p: &TrustReport, independently_verified: bool) -> bool {
    independently_verified && !p.scanned.is_empty() && !pins_conflict(p)
}

/// How the authentication terminal is started.
enum Launch {
    /// Linux: the emulator is our child and lives as long as the helper.
    Child(std::process::Command),
    /// macOS: Terminal or iTerm runs a one-shot script; `lablink` and the
    /// daemon socket for it.
    MacApp(PathBuf, PathBuf),
}

/// How long Terminal gets to start and run the script.
const MAC_START: Duration = Duration::from_secs(60);

fn run_mac_terminal(
    app: &str,
    lablink: &std::path::Path,
    socket: &std::path::Path,
    session: &Session,
    cancel: &AtomicBool,
    report: impl Fn(Progress),
) -> Result<Progress, String> {
    let pid_file = session.path().join("terminal.pid");
    let socket = format!("--socket={}", socket.display());
    let dir = format!("--session={}", session.path().display());
    crate::terminal_app::open(
        app,
        lablink,
        &[&socket, "onboard-ssh", &dir],
        Some(&pid_file),
    )
    .map_err(|e| format!("Could not open the authentication terminal: {e}"))?;
    watch_helper(session, &pid_file, MAC_START, cancel, report)
}

/// Follow a helper the app did not start itself: the session says how far it
/// got, and `pid_file` (written by the launch script) whether it still runs.
fn watch_helper(
    session: &Session,
    pid_file: &std::path::Path,
    start: Duration,
    cancel: &AtomicBool,
    report: impl Fn(Progress),
) -> Result<Progress, String> {
    let begun = Instant::now();
    let deadline = begun + Duration::from_secs(16 * 60);
    let mut previous = Progress::Waiting;
    loop {
        let pid = std::fs::read_to_string(pid_file)
            .ok()
            .and_then(|t| t.trim().parse::<libc::pid_t>().ok())
            .filter(|p| *p > 1);
        // SAFETY: signal 0 only asks whether the process exists.
        let gone = pid.is_some_and(|p| unsafe { libc::kill(p, 0) } != 0);
        let stop = cancel.load(Ordering::Acquire) || Instant::now() > deadline;
        if stop {
            session.cancel();
        }
        // Read after the liveness check: a helper that just ended has
        // already written its result.
        let progress = session.progress();
        if let Some(p) = progress.filter(|p| *p != previous) {
            previous = p;
            report(p);
        }
        match progress.filter(|p| p.finished()) {
            Some(p) => return Ok(p),
            None if gone || stop && pid.is_none() => return Ok(Progress::Cancelled),
            None if pid.is_none() && begun.elapsed() > start => {
                session.cancel();
                return Err("Could not open the authentication terminal: it did not run the setup. Check that the terminal app starts, then retry.".into());
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Run the authentication terminal until it closes, reporting progress.
/// `Err` means it never ran the helper, with the emulator's own diagnostic.
fn run_terminal(
    mut cmd: std::process::Command,
    terminal: &str,
    session: &Session,
    cancel: &AtomicBool,
    report: impl Fn(Progress),
) -> Result<Progress, String> {
    let mut child = cmd
        .spawn()
        .map_err(|_| "Could not open the authentication terminal.".to_string())?;
    let stderr = term::collect_stderr(&mut child);
    let deadline = Instant::now() + Duration::from_secs(16 * 60);
    let mut previous = Progress::Waiting;
    loop {
        if cancel.load(Ordering::Acquire) || Instant::now() > deadline {
            session.cancel();
        }
        if let Some(p) = session.progress() {
            if p != previous {
                previous = p;
                report(p);
            }
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|_| "Cannot monitor the terminal.".to_string())?
        {
            let progress = session.progress();
            // Still waiting: the helper never started. GNOME Terminal exits 0
            // even when it refuses to open a window.
            if progress == Some(Progress::Waiting) {
                let text = stderr
                    .recv_timeout(Duration::from_millis(500))
                    .unwrap_or_default();
                term::judge_exit(terminal, Ok(status), &text)
                    .map_err(|e| format!("Could not open the authentication terminal: {e}"))?;
            }
            // A success record, rather than the terminal emulator's
            // exit status, proves that both installation and test ran.
            return Ok(progress
                .filter(|p| p.finished())
                .unwrap_or(Progress::Cancelled));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lablink_core::model::KeyView;
    use std::path::Path;
    fn report() -> TrustReport {
        TrustReport {
            schema_version: 1,
            device: "home/device".into(),
            ip: "10.9.0.5".into(),
            action: "preview".into(),
            scanned: vec![KeyView {
                key_type: "ssh-ed25519".into(),
                fingerprint: "SHA256:approved".into(),
                source: None,
            }],
            pinned_before: vec![],
            pinned_now: vec![],
        }
    }
    #[test]
    fn first_use_and_existing_trust_both_need_independent_confirmation() {
        let mut r = report();
        assert!(!can_confirm(&r, false));
        assert!(can_confirm(&r, true));
        r.pinned_before = r.scanned.clone();
        assert!(!can_confirm(&r, false));
        assert!(can_confirm(&r, true));
        r.pinned_before[0].fingerprint = "SHA256:old".into();
        assert!(!can_confirm(&r, true));
        r.scanned.clear();
        assert!(!can_confirm(&r, true));
    }
    #[test]
    fn state_machine_runs_identity_authentication_test_then_naming() {
        let mut w = Onboarding::new(None, Some("home".into()));
        w.page = Page::Finding;
        w.tx.send(Event::Adopted("home/device".into())).unwrap();
        w.tx.send(Event::Preview(Ok(report()))).unwrap();
        w.events();
        assert_eq!(w.page, Page::Identity);
        assert!(!w.verified);
        w.verified = true;
        w.page = Page::Pinning;
        w.tx.send(Event::Pinned(Ok(report()))).unwrap();
        w.events();
        assert_eq!(w.page, Page::Key);
        w.page = Page::Authentication;
        w.tx.send(Event::Progress(Progress::Testing)).unwrap();
        w.events();
        assert_eq!(w.page, Page::Testing);
        w.tx.send(Event::TerminalDone(Progress::Connected, None))
            .unwrap();
        w.events();
        assert_eq!(w.page, Page::Name);
        w.tx.send(Event::Saved(Ok(()))).unwrap();
        w.events();
        assert_eq!(w.page, Page::Done);
    }
    #[test]
    fn auth_cancellation_password_username_and_server_failures_can_retry() {
        for result in [
            Progress::Cancelled,
            Progress::AuthenticationFailed,
            Progress::TestFailed,
            Progress::Unavailable,
            Progress::IdentityFailed,
        ] {
            let mut w = Onboarding::new(None, Some("home".into()));
            w.page = Page::Authentication;
            w.device = Some("home/device".into());
            w.tx.send(Event::TerminalDone(result, None)).unwrap();
            w.events();
            assert_eq!(w.page, Page::Key);
            assert!(w.error.is_some());
            assert_eq!(w.site.as_deref(), Some("home"));
            assert_eq!(w.device.as_deref(), Some("home/device"));
        }
    }
    /// Issue #28: GNOME Terminal refuses to open a window but exits 0; the
    /// wizard says why instead of "cancelled". A window closed without an
    /// error is still a cancellation.
    #[test]
    fn a_terminal_that_never_opened_shows_its_diagnostic() {
        let run = |script: &str| {
            let plan = Plan {
                device: "home/device".into(),
                username: "ops".into(),
                fingerprints: vec![format!("SHA256:{}", "A".repeat(43))],
                identity: None,
                generate_consent: true,
            };
            let session = Session::new(&plan).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let fake = dir.path().join("gnome-terminal");

            lablink_core::program::write_executable(&fake, format!("#!/bin/sh\n{script}\n"), 0o755)
                .unwrap();
            let fake = fake.to_str().unwrap();
            let cmd = term::onboarding_command(
                fake,
                Path::new("/usr/bin/true"),
                Path::new("/nonexistent/socket"),
                session.path(),
            )
            .unwrap();
            run_terminal(cmd, fake, &session, &AtomicBool::new(false), |_| {})
        };
        let err =
            run("echo '# Error creating terminal: Failed to get screen from object path /x' >&2")
                .unwrap_err();
        assert!(
            err.contains("Failed to get screen from object path"),
            "{err}"
        );
        assert!(run("exit 3").unwrap_err().contains("exited with"));
        assert_eq!(run("exit 0"), Ok(Progress::Cancelled));

        let mut w = Onboarding::new(None, Some("home".into()));
        w.page = Page::Authentication;
        w.tx.send(Event::TerminalFailed(err.clone())).unwrap();
        w.events();
        assert_eq!(w.page, Page::Key);
        assert_eq!(w.error, Some(err));
    }
    #[test]
    fn a_helper_in_another_terminal_is_followed_by_its_process() {
        let session = Session::new(&Plan {
            device: "home/device".into(),
            username: "ops".into(),
            fingerprints: vec![format!("SHA256:{}", "A".repeat(43))],
            identity: None,
            generate_consent: true,
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let pid = dir.path().join("pid");
        let watch = |cancel: bool| {
            watch_helper(
                &session,
                &pid,
                Duration::from_millis(300),
                &AtomicBool::new(cancel),
                |_| {},
            )
        };
        assert_eq!(watch(true), Ok(Progress::Cancelled), "before it started");
        assert!(watch(false).unwrap_err().contains("did not run"));
        // A window closed before the helper reported anything.
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        std::fs::write(&pid, child.id().to_string()).unwrap();
        child.wait().unwrap();
        assert_eq!(watch(false), Ok(Progress::Cancelled));
    }
    #[test]
    fn preview_pin_and_save_failures_do_not_skip_required_stages() {
        let mut w = Onboarding::new(None, Some("home".into()));
        w.tx.send(Event::Preview(Err("unreachable".into())))
            .unwrap();
        w.events();
        assert_eq!(w.page, Page::Details);
        w.verified = true;
        w.tx.send(Event::Pinned(Err("key changed".into()))).unwrap();
        w.events();
        assert_eq!(w.page, Page::Identity);
        assert!(!w.verified);
        w.tx.send(Event::Saved(Err("offline".into()))).unwrap();
        w.events();
        assert_eq!(w.page, Page::Name);
    }
    #[test]
    fn dropping_the_wizard_cancels_the_terminal_job() {
        let w = Onboarding::new(None, Some("home".into()));
        let cancel = w.cancel.clone();
        drop(w);
        assert!(cancel.load(Ordering::Acquire));
    }
    #[test]
    fn a_discovered_address_is_not_held_to_typed_address_rules() {
        let host: DiscoveredHost = serde_json::from_str(
            r#"{"ip":"127.0.0.1","mac":null,"hostname":null,"network_name":null,"interface":null,"sources":["neigh"],"ssh_port":"open","fingerprints":[],"matched_device":null,"note":null,"first_seen_ms_ago":0,"last_seen_ms_ago":0}"#,
        )
        .unwrap();
        let sites: Vec<SiteStatus> = serde_json::from_str(
            r#"[{"id":"lab","name":"Lab","state":"active","confidence":"high","selected_by":"auto","auto_detect":true,"scan":null,"evidence":[],"networks":[],"devices":{"total":0,"green":0,"yellow":0,"red":0,"gray":0}}]"#,
        )
        .unwrap();
        let mut w = Onboarding::new(Some(&host), Some("lab".into()));
        w.username = "nvidia".into();
        assert!(w.address_from_discovery());
        assert_eq!(w.details_error(&sites), None);
        // Retyped, the same address is checked like any typed address.
        w.ip = " 127.0.0.2 ".into();
        assert!(!w.address_from_discovery());
        assert_eq!(
            w.details_error(&sites).as_deref(),
            Some("127.0.0.2 is not a device address.")
        );
        // A typed wizard never counts as discovered.
        let mut t = Onboarding::new(None, Some("lab".into()));
        t.ip = "127.0.0.1".into();
        t.username = "nvidia".into();
        assert!(!t.address_from_discovery());
        assert!(t.details_error(&sites).is_some());
    }
}
