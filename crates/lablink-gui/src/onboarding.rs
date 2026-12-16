//! GUI SSH onboarding. No password widget, terminal capture or shell commands.
use crate::{term, view};
use eframe::egui::{self, RichText};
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
        if self.device.is_none() && !self.address_from_discovery() {
            if let Err(e) = manual::Target::parse(&self.ip) {
                return Some(e);
            }
        }
        if !lablink_core::config::valid_username(self.username.trim()) {
            return Some("Enter the device's SSH login username.".into());
        }
        if !sites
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
        let (ip, username, site, device, known) = (
            self.ip.trim().to_string(),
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
                if !sites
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
                } else if let Some(t) = routed_target(&c, &ip, known)? {
                    // Not on a directly attached network: LabLink cannot
                    // discover it, so it becomes a configured device.
                    add_configured(&c, &config, &site, &t, &username, &cancel, |id| {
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
            let cmd = term::onboarding_command(
                &terminal,
                &term::onboarding_binary()?,
                &socket,
                session.path(),
            )?;
            Ok::<_, String>((session, terminal, cmd))
        })();
        let (session, terminal, cmd) = match r {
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
            let done = match run_terminal(cmd, &terminal, &session, &cancel, report) {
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
        egui::Window::new("Connect a device securely").id(egui::Id::unique("ssh_onboarding"))
            .collapsible(false).resizable(false).default_width(570.0).default_pos(egui::pos2(110.0, 90.0)).show(ctx, |ui| {
                let current = match self.page {
                    Page::Details | Page::Finding => 0,
                    Page::Identity | Page::Pinning => 1,
                    Page::Key | Page::Authentication => 2,
                    Page::Testing => 3,
                    _ => 4,
                };
                for (index, label) in ["Discovering device", "Verifying device identity", "Configuring authentication", "Testing connection", "Connected"].iter().enumerate() {
                    let text = format!("{}. {}{}", index + 1, label, if index < current { " · complete" } else { "" });
                    if index == current {
                        ui.label(RichText::new(text).strong().color(egui::Color32::from_rgb(97, 175, 239)));
                    } else {
                        ui.label(text);
                    }
                }
                ui.separator();
                if let Some(e) = &self.error { view::message_with_details(ui, view::RED, e); ui.add_space(8.0); }
                match self.page {
                    Page::Details => {
                        ui.label("Choose the site and SSH username for this device.");
                        egui::ComboBox::from_id_salt("ssh_site").selected_text(sites.iter().find(|s| Some(&s.id) == self.site.as_ref()).map(|s| s.name.as_str()).unwrap_or("Select a site"))
                            .show_ui(ui, |ui| { for s in sites { ui.add_enabled_ui(s.state == SiteState::Active && self.device.is_none(), |ui| { ui.selectable_value(&mut self.site, Some(s.id.clone()), &s.name); }); } });
                        ui.label("IP address or hostname");
                        ui.add_enabled(self.device.is_none(), egui::TextEdit::singleline(&mut self.ip).hint_text("192.168.1.20, robot.local or robot.example.ts.net"));
                        ui.label("SSH username"); ui.text_edit_singleline(&mut self.username);
                        ui.weak("A device on this network is found directly. A hostname, Tailscale name or other routed address is added to the configuration and checked from here; nothing is scanned.");
                        let err = self.details_error(sites);
                        if let Some(e) = &err { ui.weak(e); }
                        if ui.add_enabled(err.is_none(), egui::Button::new("Continue")).clicked() { self.prepare(socket.to_path_buf(), config.to_path_buf(), ctx.clone()); }
                    }
                    Page::Identity => {
                        if let Some(p) = &self.preview {
                            ui.strong("Verify this device independently");
                            ui.label(format!("{} · {}", self.site.as_deref().unwrap_or(""), p.ip));
                            for k in &p.scanned { ui.label(&k.key_type); ui.monospace(&k.fingerprint); }
                            ui.label("Compare every fingerprint with the device's own console or a trusted administrator. A fingerprint shown here alone does not establish identity.");
                            ui.collapsing("How to find the fingerprint on the device", |ui| { ui.label("On the device's local console, display its SSH host-key fingerprints:"); ui.monospace("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"); ui.label("For other key types, use their matching host public-key files."); });
                            let mismatch = pins_conflict(p);
                            if mismatch { ui.colored_label(view::RED, "Security stop: these keys conflict with existing pins. Onboarding cannot replace trusted identities."); }
                            ui.checkbox(&mut self.verified, "I independently verified every fingerprint above.");
                            if ui.add_enabled(can_confirm(p, self.verified), egui::Button::new("Confirm identity and continue")).clicked() { self.pin(socket.to_path_buf(), ctx.clone()); }
                        }
                    }
                    Page::Key => {
                        ui.strong("Configure SSH authentication");
                        ui.label("LabLink opens a real terminal. Enter your SSH password directly into OpenSSH there. LabLink never reads or stores it.");
                        ui.radio_value(&mut self.create_key, false, "Use an existing SSH key");
                        if !self.create_key { ui.collapsing("Choose a different SSH key", |ui| { ui.label("Private-key path (the public .pub file must also exist)"); ui.text_edit_singleline(&mut self.identity); }); }
                        ui.radio_value(&mut self.create_key, true, "Create a new SSH key");
                        if self.create_key { ui.checkbox(&mut self.consent, "I agree to create a new key in a fresh private folder inside ~/.ssh."); ui.weak("OpenSSH will ask you for a key passphrase in the terminal. Existing keys are kept."); }
                        if ui.add_enabled(!self.create_key || self.consent, egui::Button::new("Open authentication terminal")).clicked() { self.authenticate(socket.to_path_buf(), terminal, ctx.clone()); }
                        if ui.button("Change username / verify again").clicked() { self.page = Page::Details; self.error = None; self.verified = false; }
                    }
                    Page::Authentication | Page::Testing => { ui.spinner(); ui.label(if self.page == Page::Testing { Progress::Testing.message() } else { Progress::Configuring.message() }); ui.weak("Keep the terminal open until the connection test finishes."); if ui.button("Cancel authentication").clicked() { self.cancel.store(true, Ordering::Release); } }
                    Page::Name => {
                        ui.colored_label(view::GREEN, Progress::Connected.message());
                        ui.label("Give this device a friendly name"); ui.text_edit_singleline(&mut self.friendly);
                        let valid = lablink_core::config::valid_display_name(self.friendly.trim());
                        if ui.add_enabled(valid, egui::Button::new("Save device")).clicked() {
                            self.page = Page::Saving; self.error = None;
                            let tx = self.tx.clone(); let c = Client::new(socket); let ctx = ctx.clone();
                            let device = self.device.clone().unwrap(); let label = self.friendly.trim().to_string();
                            std::thread::spawn(move || { let r = c.call(&Request::Set { device, changes: DeviceChanges { label: Some(label), ..Default::default() }}).map(|_| ()).map_err(|e| e.to_string()); let _ = tx.send(Event::Saved(r)); ctx.request_repaint(); });
                        }
                    }
                    Page::Done => { ui.colored_label(view::GREEN, format!("{} is connected at {}.", self.friendly, self.site.as_deref().unwrap_or(""))); ui.label(format!("Device reference: {}", self.device.as_deref().unwrap_or(""))); if ui.button("Done").clicked() { close = true; } }
                    _ => { ui.spinner(); ui.label(match self.page { Page::Finding => "Discovering device and checking its SSH identity…", Page::Pinning => "Rechecking and pinning the exact fingerprints you approved…", _ => "Saving your device…" }); }
                }
                ui.separator();
                if !matches!(self.page, Page::Authentication | Page::Testing | Page::Saving | Page::Done) && ui.button("Close setup").clicked() { close = true; }
                if self.device.is_some() && !self.finished { ui.weak("If setup is interrupted, the device stays tracked for retry. Approved pins and installed keys are retained."); }
            });
        close
    }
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
/// attached network), `None` when discovery found or can look for it.
fn routed_target(c: &Client, input: &str, known: bool) -> Result<Option<manual::Target>, String> {
    if known {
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

/// Add `t` to the site's configuration, restart the daemon so it monitors
/// it, and wait until LabLink has an address for it. `added` runs as soon as
/// the entry is saved so a later failure keeps the progress.
fn add_configured(
    c: &Client,
    config: &std::path::Path,
    site: &str,
    t: &manual::Target,
    username: &str,
    cancel: &AtomicBool,
    added: impl Fn(&str),
) -> Result<String, String> {
    // Skip names the daemon already uses at this site (adopted devices are
    // not in the file).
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
        id = manual::add_to_config(cfg, site, &n, t, username)?;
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
        use std::os::unix::fs::PermissionsExt;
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
            std::fs::write(&fake, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
            let fake = fake.to_str().unwrap();
            let cmd = term::onboarding_command(
                fake,
                Path::new("/bin/true"),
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
