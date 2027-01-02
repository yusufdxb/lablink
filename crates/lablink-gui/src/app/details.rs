//! One device: what it is, what to do with it, what is wrong, and behind
//! disclosures everything LabLink knows about it.
use super::*;
use lablink_core::config::Availability;
use lablink_core::model::NetworkState;

/// What the trust panel asked for.
pub(crate) enum TrustStep {
    None,
    Pin(Vec<String>, bool),
    Close,
}

/// Compare the scanned fingerprints and confirm exactly those. Two explicit
/// steps: scanning shows them, pinning is a separate click behind a separate
/// confirmation.
pub(crate) fn trust_ui(ui: &mut egui::Ui, panel: &mut TrustPanel) -> TrustStep {
    let mut step = TrustStep::None;
    if panel.loading {
        kit::busy(
            ui,
            "Reading the device's identity. Nothing is trusted yet\u{2026}",
        );
    }
    if let Some(e) = &panel.error {
        kit::notice(ui, Level::Bad, e, false);
    }
    if let Some(d) = &panel.done {
        kit::notice(ui, Level::Good, d, false);
    }
    let pinning = panel.pinning;
    if let Some(plan) = panel.plan.as_mut() {
        if plan.warn() {
            kit::notice(ui, Level::Bad, "Security stop: this device's identity is not the one you trusted. It may have been reinstalled, or something is impersonating it. Do not continue until you know why.", false);
        }
        kit::body(ui, "Compare this fingerprint with the one the device itself shows. They must match exactly.");
        for k in &plan.scanned {
            kit::small(ui, format!("{} at {}", k.key_type, plan.ip));
            kit::code_block(ui, &k.fingerprint);
        }
        kit::disclosure(
            ui,
            ("trust-how", &plan.device),
            "How to see it on the device",
            false,
            |ui| {
                kit::small(
                    ui,
                    "On the device's own screen, or in a session you already trust, run:",
                );
                kit::code_block(ui, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
            },
        );
        if !plan.pinned_before.is_empty() {
            kit::disclosure(
                ui,
                ("trust-before", &plan.device),
                "Trusted until now",
                plan.warn(),
                |ui| {
                    for k in &plan.pinned_before {
                        kit::small(
                            ui,
                            format!("{} {}", k.key_type, k.source.as_deref().unwrap_or("")),
                        );
                        kit::code_block(ui, &k.fingerprint);
                    }
                },
            );
        }
        ui.add_space(4.0);
        kit::confirm(
            ui,
            &mut plan.verified_oob,
            if plan.replace_required {
                "I verified this device independently. Replace the identity I trusted before."
            } else {
                "I compared every fingerprint above with the device itself."
            },
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let text = if plan.replace_required {
                "Replace trusted identity"
            } else {
                "Trust this device"
            };
            let b = if plan.replace_required {
                kit::danger(text)
            } else {
                kit::primary(text)
            };
            if ui.add_enabled(plan.can_pin() && !pinning, b).clicked() {
                if let Some((confirm, replace)) = plan.request() {
                    step = TrustStep::Pin(confirm, replace);
                }
            }
            if ui.add(kit::button("Cancel")).clicked() {
                step = TrustStep::Close;
            }
            if pinning {
                ui.spinner();
            }
        });
    } else if !panel.loading && ui.add(kit::button("Close").small()).clicked() {
        step = TrustStep::Close;
    }
    step
}

fn fix_label(a: Fix) -> &'static str {
    match a {
        Fix::SshSetup => "Set up SSH login",
        Fix::Trust => "Verify identity",
        Fix::TrustReplace => "Review changed identity",
        Fix::Discover => "Look for it",
        Fix::EnableMonitoring => "Turn monitoring on",
        Fix::EditSettings => "Edit device",
        Fix::CheckGateway => "Show gateway",
        Fix::SwitchSite => "Use this site",
    }
}

impl App {
    pub(super) fn details(&mut self, ui: &mut egui::Ui) {
        let Some(name) = self.selected.clone() else {
            return;
        };
        let device = self.devices.iter().find(|d| d.id == name).cloned();
        kit::page(ui, "details", 760.0, |ui| {
            if ui
                .add(kit::ghost("Devices").icon(Icon::ChevronLeft).small())
                .clicked()
            {
                self.selected = None;
            }
            ui.add_space(6.0);
            match device {
                Some(d) => self.details_body(ui, &d),
                None if !self.polled => kit::busy(ui, "Loading\u{2026}"),
                None => kit::empty(
                    ui,
                    Icon::Device,
                    "This device is no longer here",
                    &format!("LabLink does not track {name} any more."),
                    |_| {},
                ),
            }
        });
    }

    fn details_body(&mut self, ui: &mut egui::Ui, d: &DeviceStatus) {
        // Requests use the canonical site/name: names may repeat across sites.
        let name = d.id.clone();
        let ssh = d.ssh_port != PortState::Disabled;
        let on_demand = self.on_demand(&name);
        kit::card(ui, |ui| {
            let mut about = vec![view::hardware(d).to_string()];
            about.extend(d.ip.clone());
            about.push(if self.is_remote(d) {
                view::tailnet_text(d).unwrap_or_default()
            } else {
                d.site_name.clone()
            });
            let (word, level) = view::presence(d, on_demand);
            kit::row_head(
                ui,
                view::device_icon(d),
                view::display_name(d),
                &about.join("  \u{b7}  "),
                |ui| {
                    kit::pill(ui, level, word);
                },
            );
            ui.add_space(12.0);
            self.device_actions(ui, d, ssh);
        });
        if let Some(e) = &self.detail_error {
            kit::notice(ui, Level::Bad, e, false);
        }
        // A device that sleeps by plan needs no explanation of a failure.
        let asleep = (on_demand && view::presence(d, true).0 == "Asleep or off")
            || (!view::connected(d) && view::presence(d, on_demand).0 == "Offline");
        if let Some(e) = explain::explain(d).filter(|_| !asleep) {
            self.explanation(ui, d, &e);
        }
        self.trust_section(ui, &name);
        self.test_ssh_section(ui, &name);
        if self.show_edit {
            self.edit_section(ui, &name);
        }

        let steps = flow::lifecycle(d);
        if !asleep && steps.iter().any(|s| s.state != StepState::Done) {
            kit::disclosure(ui, ("setup", &name), "Setup progress", false, |ui| {
                for s in &steps {
                    let (l, icon) = match s.state {
                        StepState::Done => (Level::Good, Icon::Check),
                        StepState::Next => (Level::Warn, Icon::ChevronRight),
                        StepState::Later => (Level::Neutral, Icon::Clock),
                        StepState::Stop => (Level::Bad, Icon::ShieldAlert),
                    };
                    ui.horizontal(|ui| {
                        let c = crate::theme::level_color(ui, l);
                        kit::glyph(ui, icon, 16.0, c);
                        ui.label(RichText::new(s.title).font(crate::theme::medium(14.0)));
                        if s.state != StepState::Done {
                            kit::small(ui, &s.hint);
                        }
                    });
                }
            });
        }

        kit::card(ui, |ui| {
            ui.label(kit::title("Connection"));
            for i in view::indicators(d) {
                kit::fact(ui, i.name, |ui| {
                    kit::status_line(ui, i.level, view::plain(i.word));
                });
            }
            if let Some(ms) = d.latency_ms {
                let time = lablink_core::time::format_latency(ms);
                kit::fact_text(ui, "Response time", time);
            }
            let seen = d
                .last_seen_ms
                .map_or("Never".into(), |m| format!("{} ago", format_age(m)));
            kit::fact_text(ui, "Last seen", seen);
            if let Some(g) = &d.via {
                kit::fact_text(ui, "Reached through", g);
            } else if let Some(t) = view::tailnet_text(d).filter(|_| self.is_remote(d)) {
                kit::fact_text(ui, "Reached through", t);
            }
            for s in &d.services {
                let (w, l) = view::service_word(s.state);
                kit::fact(ui, &s.name, |ui| {
                    kit::status_line(ui, l, view::plain(w));
                    if let Some(t) = &s.detail {
                        kit::small(ui, t);
                    }
                });
            }
        });
        // Whether it may sleep is a setting of a device of a site.
        if self.sites.iter().any(|s| s.id == d.site) {
            self.power_card(ui, d, on_demand);
        }
        self.health_card(ui, d);

        ui.add_space(4.0);
        if ssh {
            kit::disclosure(ui, ("run", &name), "Run a command", false, |ui| {
                self.run_section(ui, &name)
            });
        }
        kit::disclosure(
            ui,
            ("history", &name),
            "Activity",
            self.history.is_some(),
            |ui| self.history_section(ui, &name),
        );
        kit::disclosure(
            ui,
            ("info", &name),
            "Technical details",
            false,
            |ui| match &self.detail {
                Some(det) if det.status.id == name => kit::card(ui, |ui| info(ui, det)).inner,
                _ if self.detail_error.is_none() => kit::busy(ui, "Loading\u{2026}"),
                _ => {}
            },
        );
    }

    fn device_actions(&mut self, ui: &mut egui::Ui, d: &DeviceStatus, ssh: bool) {
        let name = d.id.clone();
        let verified = d.identity == IdentityState::Verified;
        ui.horizontal_wrapped(|ui| {
            if ssh && !verified && d.identity != IdentityState::Mismatch {
                // The next step; the others wait for it.
                if ui
                    .add_enabled(
                        self.trust.is_none(),
                        kit::primary("Verify identity").icon(Icon::Shield),
                    )
                    .clicked()
                {
                    self.start_trust(&name);
                }
            } else if ssh
                && ui
                    .add_enabled(
                        verified,
                        if verified {
                            kit::primary("Open terminal")
                        } else {
                            kit::button("Open terminal")
                        }
                        .icon(Icon::Terminal),
                    )
                    .on_disabled_hover_text("Verify the device's identity first")
                    .clicked()
            {
                self.open_terminal(&["ssh", &name]);
            }
            if ssh {
                if ui
                    .add_enabled(
                        files_device_ready(d),
                        kit::button("Files").icon(Icon::Folder),
                    )
                    .on_disabled_hover_text("Needs a trusted device that can be reached from here")
                    .clicked()
                {
                    self.files.open(name.clone());
                    self.tab = Tab::Files;
                }
                if self.ros_enabled()
                    && ui
                        .add_enabled(verified, kit::button("ROS Connect").icon(Icon::Ros))
                        .on_disabled_hover_text("Verify the device's identity first")
                        .clicked()
                {
                    self.open_ros(name.clone());
                }
            }
            let testing = self.test_ssh.as_ref().is_some_and(|t| t.busy);
            kit::more_menu(ui, "More device actions", |ui| {
                if ssh {
                    if kit::menu_item(
                        ui,
                        Icon::Link,
                        "Test SSH login",
                        verified && d.ip.is_some() && !testing,
                    ) {
                        self.test_ssh = Some(TestSsh {
                            device: name.clone(),
                            busy: true,
                            result: None,
                        });
                        self.worker.send(Cmd::TestSsh(name.clone()));
                    }
                    if kit::menu_item(ui, Icon::Shield, "Review identity\u{2026}", true) {
                        self.start_trust(&name);
                    }
                    if kit::menu_item(
                        ui,
                        Icon::Key,
                        "Set up SSH login\u{2026}",
                        self.onboarding.is_none(),
                    ) {
                        self.onboarding = Some(Onboarding::for_device(d));
                    }
                }
                if kit::menu_item(ui, Icon::Pulse, "Check health", !self.doctor.busy) {
                    self.start_doctor(name.clone(), vec![name.clone()]);
                }
                if kit::menu_item(ui, Icon::Copy, "Copy address", d.ip.is_some()) {
                    if let Some(ip) = &d.ip {
                        ui.ctx().copy_text(ip.clone());
                    }
                }
                if kit::menu_item(ui, Icon::Pencil, "Edit device", true) {
                    self.show_edit = !self.show_edit;
                }
                let (word, on) = if d.monitoring {
                    ("Turn monitoring off", false)
                } else {
                    ("Turn monitoring on", true)
                };
                if kit::menu_item(ui, Icon::Eye, word, true) {
                    self.apply_changes(
                        &name,
                        DeviceChanges {
                            monitoring: Some(on),
                            ..Default::default()
                        },
                    );
                }
                // A machine of a tailnet is here for as long as it is there.
                let own = self.sites.iter().any(|s| s.id == d.site);
                if own {
                    kit::divider(ui);
                }
                if own && kit::menu_item_danger(ui, Icon::Trash, "Remove device\u{2026}") {
                    let configured = self
                        .detail
                        .as_ref()
                        .filter(|det| det.status.id == name)
                        .map(|det| det.configured);
                    self.remove = Some(RemoveDialog {
                        device: name.clone(),
                        title: format!("{} ({})", view::display_name(d), d.site_name),
                        configured,
                        monitoring: d.monitoring,
                        busy: false,
                        error: None,
                    });
                }
            });
        });
    }

    fn explanation(&mut self, ui: &mut egui::Ui, d: &DeviceStatus, e: &explain::Explanation) {
        let level = if e.security_stop {
            Level::Bad
        } else {
            view::color_level(e.color)
        };
        let mut fix: Option<Fix> = None;
        let (head, text) = view::plain_problem(d, e);
        kit::alert_card(ui, level, |ui| {
            ui.horizontal(|ui| {
                let c = crate::theme::level_color(ui, level);
                let icon = match level {
                    Level::Bad if e.security_stop => Icon::ShieldAlert,
                    Level::Neutral => Icon::Info,
                    _ => Icon::Warning,
                };
                kit::glyph(ui, icon, 20.0, c);
                ui.add(egui::Label::new(kit::title(&head)).wrap());
            });
            kit::muted(ui, &text);
            // "Verify identity" is the main button of the page already.
            let actions: Vec<Fix> = e
                .actions
                .iter()
                .copied()
                .filter(|a| *a != Fix::Trust || d.identity != IdentityState::Unverified)
                .collect();
            if !actions.is_empty() {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    for a in &actions {
                        if ui.add(kit::button(fix_label(*a))).clicked() {
                            fix = Some(*a);
                        }
                    }
                });
            }
            kit::disclosure(ui, ("why", &d.id), "Diagnostics", false, |ui| {
                kit::fact_text(ui, "State", format!("{}. {}", e.headline, e.summary));
                kit::fact_text(ui, "Next step", &e.next_step);
                if !e.failed.is_empty() {
                    ui.label(kit::strong("What failed"));
                    for f in &e.failed {
                        kit::bullet(ui, f);
                    }
                }
                if !e.still_works.is_empty() {
                    ui.label(kit::strong("What still works"));
                    for w in &e.still_works {
                        kit::bullet(ui, w);
                    }
                }
                kit::fact_text(ui, "Likely cause", &e.likely_cause);
                let mut raw: Vec<String> = d.reasons.clone();
                if let Some(err) = self.detail.as_ref().and_then(|x| x.last_error.clone()) {
                    raw.push(format!("last error: {err}"));
                }
                raw.extend(e.actions.iter().map(|a| a.command(d)));
                if !raw.is_empty() {
                    kit::code_block(ui, &raw.join("\n"));
                }
            });
        });
        match fix {
            Some(Fix::SshSetup) => self.onboarding = Some(Onboarding::for_device(d)),
            Some(Fix::Trust) | Some(Fix::TrustReplace) => self.start_trust(&d.id),
            Some(Fix::Discover) => self.start_discover(),
            Some(Fix::SwitchSite) => {
                self.worker.send(Cmd::SetSiteMode(Some(d.site.clone())));
                self.view = SiteView::Current;
            }
            Some(Fix::EnableMonitoring) => self.apply_changes(
                &d.id,
                DeviceChanges {
                    monitoring: Some(true),
                    ..Default::default()
                },
            ),
            Some(Fix::EditSettings) => self.show_edit = true,
            Some(Fix::CheckGateway) => {
                if let Some(gw) = d.via.clone() {
                    self.select(lablink_core::config::device_id(&d.site, &gw));
                }
            }
            None => {}
        }
    }

    fn test_ssh_section(&mut self, ui: &mut egui::Ui, name: &str) {
        let Some(t) = self.test_ssh.as_ref().filter(|t| t.device == name) else {
            return;
        };
        let mut setup = false;
        if t.busy {
            kit::busy(ui, "Testing the SSH login\u{2026}");
        }
        match &t.result {
            Some(Ok(r)) if r.exit_code == Some(0) => {
                kit::notice(
                    ui,
                    Level::Good,
                    &format!("The SSH login works ({:.1} s).", r.duration.as_secs_f32()),
                    false,
                );
            }
            Some(Ok(r)) => {
                let why = lablink_core::ssh::classify_ssh_failure(&r.stderr);
                kit::notice(
                    ui,
                    Level::Bad,
                    &format!(
                        "The SSH login did not work. {}{}{}\n{}",
                        why.advice(name),
                        view::DETAILS,
                        why.describe(),
                        r.stderr.trim()
                    ),
                    false,
                );
                if matches!(why, lablink_core::ssh::SshFailure::AuthFailed { .. }) {
                    setup = ui.add(kit::button("Set up SSH login")).clicked();
                }
            }
            Some(Err(f)) => {
                kit::notice(
                    ui,
                    Level::Bad,
                    &format!("The SSH login was not tested: {}", f.message),
                    false,
                );
            }
            None => {}
        }
        if setup {
            if let Some(d) = self.devices.iter().find(|d| d.id == name) {
                self.onboarding = Some(Onboarding::for_device(d));
            }
        }
    }

    fn trust_section(&mut self, ui: &mut egui::Ui, name: &str) {
        let Some(panel) = self.trust.as_mut().filter(|p| p.device == name) else {
            return;
        };
        let step = kit::card(ui, |ui| {
            ui.label(kit::title("Verify identity"));
            trust_ui(ui, panel)
        })
        .inner;
        self.trust_step(step);
    }

    pub(super) fn trust_step(&mut self, step: TrustStep) {
        match step {
            TrustStep::Pin(confirm, replace) => {
                if let Some(p) = self.trust.as_mut() {
                    p.pinning = true;
                    p.error = None;
                    self.worker.send(Cmd::TrustPin {
                        device: p.device.clone(),
                        confirm,
                        replace,
                    });
                }
            }
            TrustStep::Close => self.trust = None,
            TrustStep::None => {}
        }
    }

    /// Is it awake, and may it sleep. LabLink sends neither wake nor sleep
    /// commands; the card says so instead of offering dead buttons.
    fn power_card(&mut self, ui: &mut egui::Ui, d: &DeviceStatus, on_demand: bool) {
        let configured = self.availability.contains_key(&d.id);
        let mut may_sleep = on_demand;
        let mut changed = false;
        kit::card(ui, |ui| {
            let (word, level) = match d.network {
                NetworkState::Online | NetworkState::Degraded => ("Awake", Level::Good),
                NetworkState::Offline if on_demand => ("Asleep or off", Level::Neutral),
                NetworkState::Offline => ("Not answering", Level::Warn),
                NetworkState::Unknown => ("Unknown", Level::Neutral),
            };
            kit::setting(ui, "Wake and sleep", "", |ui| {
                kit::pill(ui, level, word);
            });
            kit::divider(ui);
            if configured {
                ui.add_enabled_ui(!self.config_saving, |ui| {
                    changed = kit::toggle(
                        ui,
                        &mut may_sleep,
                        "This device may sleep or be switched off",
                        "When it does not answer, LabLink shows it as asleep instead of failed. Saving restarts the LabLink service.",
                    );
                });
            } else {
                kit::small(ui, "Devices added from discovery are always expected to be on. To let one sleep, define it in config.yaml with availability: on_demand.");
            }
            kit::small(
                ui,
                "This version of LabLink cannot wake a device or put it to sleep.",
            );
        });
        if changed {
            self.set_availability(
                &d.id,
                if may_sleep {
                    Availability::OnDemand
                } else {
                    Availability::Always
                },
            );
        }
    }

    fn set_availability(&mut self, id: &str, to: Availability) {
        let expected = match lablink_setup::configfile::load_or_default(&self.config_path) {
            Ok(c) => c,
            Err(e) => return self.say(false, format!("The configuration could not be read: {e}")),
        };
        let mut cfg = expected.clone();
        for s in &mut cfg.sites {
            for dev in &mut s.devices {
                if lablink_core::config::device_id(&s.id, &dev.name) == id {
                    dev.availability = to;
                }
            }
        }
        if cfg == expected {
            return;
        }
        self.config_saving = true;
        self.worker.send(Cmd::SaveConfig {
            cfg: Box::new(cfg),
            expected: Box::new(expected),
            path: self.config_path.clone(),
        });
    }

    fn health_card(&mut self, ui: &mut egui::Ui, d: &DeviceStatus) {
        let mut run = false;
        kit::card(ui, |ui| {
            let rep = self.doctor.device(&d.id);
            let busy = self.doctor.busy;
            kit::setting(
                ui,
                "Health",
                if rep.is_none() {
                    "Disk, temperature, GPU and more. Only reads, changes nothing."
                } else {
                    ""
                },
                |ui| {
                    if ui
                        .add_enabled(!busy, kit::button("Check now").small())
                        .clicked()
                    {
                        run = true;
                    }
                    if let Some(rep) = rep {
                        let (w, l) = health::overall(rep);
                        kit::pill(ui, l, w);
                    }
                },
            );
            if busy && self.doctor.scope == d.id {
                kit::busy(ui, "Checking\u{2026}");
            } else if let Some(rep) = rep {
                kit::divider(ui);
                health::check_rows(ui, rep);
            }
            if let (Some(Err(f)), true) = (&self.doctor.result, self.doctor.scope == d.id) {
                kit::notice(ui, Level::Bad, &f.message, false);
            }
        });
        if run {
            self.start_doctor(d.id.clone(), vec![d.id.clone()]);
        }
    }

    fn history_section(&mut self, ui: &mut egui::Ui, name: &str) {
        if self.history_loading {
            kit::busy(ui, "Loading\u{2026}");
        } else if self.history.is_none() {
            // Opened now: load it.
            self.history_loading = true;
            self.worker.send(Cmd::History(name.to_string()));
        }
        match &self.history {
            Some(Ok(events)) if events.is_empty() => {
                kit::muted(ui, "Nothing has happened yet.");
            }
            Some(Ok(events)) => {
                kit::card(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("history")
                        .max_height(280.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| event_list(ui, events.iter().rev()));
                });
            }
            Some(Err(f)) => {
                kit::notice(ui, Level::Bad, &f.message, false);
            }
            None => {}
        }
    }

    fn edit_section(&mut self, ui: &mut egui::Ui, name: &str) {
        let loaded = self.edit_for.as_deref() == Some(name);
        let adopted = self
            .detail
            .as_ref()
            .is_some_and(|d| d.status.id == name && !d.configured);
        let mut apply = false;
        let mut close = false;
        kit::card(ui, |ui| {
            ui.label(kit::title("Edit device"));
            ui.add_enabled_ui(loaded, |ui| {
                device_form(ui, &mut self.edit, adopted);
                kit::small(ui, "Empty fields go back to what the configuration says.");
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let changed = self.edit.changes(&self.edit_orig).is_some();
                    apply = ui.add_enabled(changed, kit::primary("Save")).clicked();
                    close = ui.add(kit::button("Close")).clicked();
                });
            });
        });
        if apply {
            if let Some(changes) = self.edit.changes(&self.edit_orig) {
                self.apply_changes(name, changes);
            }
        }
        if close {
            self.show_edit = false;
            self.edit = self.edit_orig.clone();
        }
    }

    fn run_section(&mut self, ui: &mut egui::Ui, name: &str) {
        let mut go = false;
        ui.horizontal(|ui| {
            let w = ui.available_width() - 80.0;
            let edit = kit::input(
                ui,
                &mut self.run.command,
                "One command, such as uname -a",
                w,
            );
            edit.widget_info(|| egui::WidgetInfo::labeled(egui::Role::TextInput, true, "Command"));
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let can = !self.run.busy && !self.run.command.trim().is_empty();
            go = ui.add_enabled(can, kit::button("Run")).clicked() || (enter && can);
        });
        if go {
            self.run.busy = true;
            self.run.result = None;
            self.worker.send(Cmd::Run {
                device: name.to_string(),
                command: self.run.command.trim().to_string(),
            });
        }
        if self.run.busy {
            kit::busy(ui, "Running, for at most 30 seconds\u{2026}");
        }
        match &self.run.result {
            Some(Ok(r)) => {
                let status = if r.timed_out {
                    "Stopped after 30 seconds".to_string()
                } else if let Some(c) = r.exit_code {
                    format!("Finished with exit code {c}")
                } else if let Some(s) = r.signal {
                    format!("Ended by signal {s}")
                } else {
                    "Ended without an exit status".to_string()
                };
                kit::status_line(
                    ui,
                    if r.exit_code == Some(0) {
                        Level::Good
                    } else {
                        Level::Bad
                    },
                    format!("{status} ({:.1} s)", r.duration.as_secs_f32()),
                );
                if r.truncated {
                    kit::status_line(ui, Level::Warn, "The output was too long and is cut.");
                }
                egui::ScrollArea::vertical()
                    .id_salt("run_out")
                    .max_height(280.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if !r.stdout.is_empty() {
                            kit::code_block(ui, &r.stdout);
                        }
                        if !r.stderr.is_empty() {
                            kit::small(ui, "Errors and messages");
                            kit::code_block(ui, &r.stderr);
                        }
                    });
            }
            Some(Err(f)) => {
                kit::notice(
                    ui,
                    Level::Bad,
                    &format!("The command did not run: {}", f.message),
                    false,
                );
            }
            None => {}
        }
    }
}

/// The editable settings of a device; also used on the Settings page.
pub(crate) fn device_form(ui: &mut egui::Ui, e: &mut DeviceEdit, ssh_editable: bool) {
    kit::field(ui, "Name shown", &mut e.label, "e.g. Bench robot");
    ui.add_enabled_ui(e.ssh, |ui| {
        kit::field(
            ui,
            "SSH username",
            &mut e.username,
            "From your SSH configuration",
        );
    });
    kit::setting(ui, "Type", "", |ui| {
        profile_choice(ui, "edit_profile", &mut e.profile)
    });
    if e.profile == Some(Profile::NetworkOnly) {
        e.ssh = false;
    }
    ui.add_enabled_ui(ssh_editable, |ui| {
        kit::toggle(
            ui,
            &mut e.ssh,
            "LabLink logs in over SSH",
            if ssh_editable {
                ""
            } else {
                "Set with ssh: in the configuration file for this device."
            },
        );
    });
    kit::toggle(
        ui,
        &mut e.monitoring,
        "Monitoring",
        "Keep checking whether it answers.",
    );
}

pub(super) fn profile_choice(ui: &mut egui::Ui, id: &str, value: &mut Option<Profile>) {
    kit::combo_name(
        kit::combo(id)
            .selected_text(value.map_or("Not set", |p| p.title()))
            .width(200.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(value, None, "Not set");
                for p in Profile::ALL {
                    ui.selectable_value(value, Some(p), p.title())
                        .on_hover_text(p.summary());
                }
            }),
        "Kind of device",
    );
}

fn event_list<'a>(ui: &mut egui::Ui, events: impl Iterator<Item = &'a HistoryEvent>) {
    let now = now_ms();
    for e in events {
        kit::fact(
            ui,
            &format!("{} ago", format_age(now.saturating_sub(e.ts_ms))),
            |ui| {
                kit::body(ui, &e.message);
                kit::small(ui, &e.kind);
            },
        );
    }
}

/// Everything the daemon knows about the device.
fn info(ui: &mut egui::Ui, d: &DeviceDetail) {
    let s = &d.status;
    let or_dash = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".into());
    let keys = |list: &[lablink_core::model::KeyView]| {
        if list.is_empty() {
            return "-".to_string();
        }
        list.iter()
            .map(|k| {
                let src = k
                    .source
                    .as_deref()
                    .map(|s| format!(" [{s}]"))
                    .unwrap_or_default();
                format!("{} {}{src}", k.key_type, k.fingerprint)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut names: Vec<&str> = Vec::new();
    for n in d
        .hostnames
        .iter()
        .chain(&d.learned_hostnames)
        .chain(&d.mdns_names)
    {
        if !names.contains(&n.as_str()) {
            names.push(n);
        }
    }
    kit::fact_mono(ui, "Reference", &s.id);
    kit::fact_text(ui, "Label", or_dash(&s.label));
    kit::fact_text(ui, "State", s.color.as_str());
    kit::fact_text(
        ui,
        "Hostname",
        if names.is_empty() {
            "-".into()
        } else {
            names.join(", ")
        },
    );
    kit::fact_mono(ui, "Current IP", or_dash(&s.ip));
    kit::fact_mono(
        ui,
        "MAC",
        if d.macs.is_empty() {
            "-".into()
        } else {
            d.macs.join(", ")
        },
    );
    kit::fact_text(
        ui,
        "Network",
        format!("{} / {}", or_dash(&s.network_name), or_dash(&s.interface)),
    );
    kit::fact_text(ui, "Identity", view::identity_word(s.identity).0);
    if s.ssh_port == PortState::Disabled {
        kit::fact_text(ui, "SSH", "not used (network-only)");
    } else {
        kit::fact_text(
            ui,
            "SSH",
            format!(
                "port {}, login {}",
                view::port_word(s.ssh_port),
                view::auth_word(s.ssh_auth)
            ),
        );
    }
    kit::fact_mono(
        ui,
        "SSH username",
        d.active_username
            .as_deref()
            .or(s.username.as_deref())
            .unwrap_or("(from ~/.ssh/config)"),
    );
    kit::fact_mono(
        ui,
        "SSH target",
        format!(
            "Host {} -> {}:{}",
            d.ssh_host,
            s.ip.as_deref().unwrap_or("?"),
            d.ssh_port
        ),
    );
    kit::fact_text(ui, "Type", s.profile.map_or("Not set", |p| p.title()));
    kit::fact_text(
        ui,
        "Capabilities",
        s.capabilities
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    );
    kit::fact_text(ui, "Monitoring", if s.monitoring { "On" } else { "Off" });
    kit::fact_mono(ui, "Trusted keys", keys(&d.pinned_keys));
    kit::fact_mono(ui, "Observed keys", keys(&d.observed_keys));
    kit::fact(ui, "Addresses", |ui| {
        if d.addresses.is_empty() {
            kit::body(ui, "-");
        }
        for a in &d.addresses {
            let mark = if a.current { " (current)" } else { "" };
            kit::mono(
                ui,
                format!(
                    "{}{mark}  {}  {}  seen {} ago",
                    a.ip,
                    a.network_name.as_deref().unwrap_or("-"),
                    a.mac.as_deref().unwrap_or("-"),
                    format_age(a.last_seen_ms_ago)
                ),
            );
        }
    });
    kit::fact_text(ui, "Last error", or_dash(&d.last_error));
    if !d.recent_events.is_empty() {
        kit::divider(ui);
        ui.label(kit::strong("Recent events"));
        egui::ScrollArea::vertical()
            .id_salt("recent")
            .max_height(160.0)
            .auto_shrink([false, true])
            .show(ui, |ui| event_list(ui, d.recent_events.iter().rev()));
    }
}
