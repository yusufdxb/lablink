//! Finding devices, and the dialogs that belong to it.
use super::*;

impl App {
    pub(super) fn active_site(&self) -> Option<String> {
        self.sites
            .iter()
            .find(|s| s.state == SiteState::Active)
            .map(|s| s.id.clone())
    }

    pub(super) fn connect_by_address(&mut self) {
        self.onboarding = Some(Onboarding::new(None, self.active_site()));
    }

    /// Default site of a found host: the one whose network it is on, else
    /// the only active one.
    fn site_for(&self, h: &DiscoveredHost) -> Option<String> {
        h.site.clone().or_else(|| {
            let mut active = self.sites.iter().filter(|s| s.state == SiteState::Active);
            match (active.next(), active.next()) {
                (Some(one), None) => Some(one.id.clone()),
                _ => None,
            }
        })
    }

    pub(super) fn discover_page(&mut self, ui: &mut egui::Ui) {
        let mut connect: Option<DiscoveredHost> = None;
        let mut track: Option<DiscoveredHost> = None;
        let mut start = false;
        let mut by_address = false;
        let mut open: Option<String> = None;
        kit::page(ui, "discover", 860.0, |ui| {
            kit::header(
                ui,
                "Discover",
                "Find computers and robots on the networks you allowed.",
                |ui| {
                    if ui
                        .add_enabled(
                            !self.discover_busy && self.poll_error.is_none(),
                            kit::primary("Discover devices").icon(Icon::Search),
                        )
                        .clicked()
                    {
                        start = true;
                    }
                    if ui
                        .add_enabled(self.onboarding.is_none(), kit::button("Enter an address"))
                        .clicked()
                    {
                        by_address = true;
                    }
                },
            );
            if self.discover_busy {
                let text = match &self.scanning {
                    Some((o, t)) => format!(
                        "Scanning {} ({} addresses), {} s\u{2026}",
                        o.cidr,
                        o.hosts,
                        t.elapsed().as_secs()
                    ),
                    None => "Looking for devices. This can take up to a minute\u{2026}".into(),
                };
                kit::card(ui, |ui| kit::busy(ui, text));
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(500));
            }
            if let Some(e) = &self.discovered_error {
                kit::notice(ui, Level::Bad, e, false);
            }
            if let Some(Ok(r)) = &self.discover_report {
                scan::forbidden_notice(ui, r);
            }
            if let Some(Err(f)) = &self.discover_report {
                kit::notice(ui, Level::Bad, &f.message, false);
            }
            let (new, tracked) = flow::split_discovered(&self.discovered);
            if new.is_empty() && !self.discover_busy {
                kit::empty(
                    ui,
                    Icon::Search,
                    "No new devices",
                    "Check that the device is on and connected to the same network, then discover again. You can also enter its address.",
                    |_| {},
                );
            } else if !new.is_empty() {
                kit::section(ui, &format!("Found ({})", new.len()));
            }
            for h in &new {
                match host_card(ui, h) {
                    Some(HostAction::Connect) => connect = Some((*h).clone()),
                    Some(HostAction::Track) => track = Some((*h).clone()),
                    None => {}
                }
            }

            let offers = scan::offers(&self.sites);
            kit::section(ui, "Look harder");
            kit::card(ui, |ui| {
                kit::muted(ui, scan::scanning_line(&self.sites));
                if offers.is_empty() {
                    kit::small(ui, "No network you allowed is connected right now, so there is nothing to scan. Enter the device's address instead, or allow a network under Sites.");
                }
                for o in offers {
                    kit::divider(ui);
                    kit::setting(
                        ui,
                        &o.cidr,
                        &format!("{}, {}. {} addresses.", o.network, o.site_name, o.hosts),
                        |ui| {
                            let b = kit::button("Scan once\u{2026}").small();
                            if ui
                                .add_enabled(!self.discover_busy && self.scan_confirm.is_none(), b)
                                .clicked()
                            {
                                self.scan_confirm = Some(o.clone());
                            }
                        },
                    );
                }
            });

            if !tracked.is_empty() {
                kit::disclosure(
                    ui,
                    "tracked",
                    &format!("Already added ({})", tracked.len()),
                    false,
                    |ui| {
                        for h in &tracked {
                            let id = h.matched_device.clone().unwrap_or_default();
                            let name = self
                                .devices
                                .iter()
                                .find(|d| d.id == id)
                                .map_or(id.clone(), |d| view::display_name(d).to_string());
                            if kit::card_button(
                                ui,
                                ("tracked", &h.ip),
                                &format!("Open {name}"),
                                |ui| {
                                    kit::row_head(ui, Icon::Device, &name, &h.ip, |ui| {
                                        let c = crate::theme::pal(ui).muted;
                                        kit::glyph(ui, Icon::ChevronRight, 16.0, c);
                                    });
                                    host_facts(ui, h);
                                },
                            )
                            .clicked()
                            {
                                open = Some(id);
                            }
                        }
                    },
                );
            }
            if let Some(Ok(r)) = &self.discover_report {
                kit::disclosure(
                    ui,
                    "stages",
                    "Diagnostics of the last discovery",
                    false,
                    |ui| {
                        kit::card(ui, |ui| {
                            kit::small(
                                ui,
                                scan::headline(new.len(), tracked.len(), &self.last_scans),
                            );
                            for s in &r.stages {
                                let l = match s.result.as_str() {
                                    "ok" => Level::Good,
                                    "skipped" => Level::Neutral,
                                    _ => Level::Bad,
                                };
                                kit::fact(ui, &s.stage, |ui| {
                                    kit::status_line(
                                        ui,
                                        l,
                                        format!("{} ({} ms)", s.result, s.duration_ms),
                                    );
                                    kit::small(ui, &s.detail);
                                });
                            }
                        });
                    },
                );
            }
        });
        if start {
            self.start_discover();
        }
        if by_address {
            self.connect_by_address();
        }
        if let Some(id) = open {
            self.select(id);
        }
        if let Some(h) = track {
            let mut form = AdoptForm::for_host(&h);
            form.ssh = false;
            self.adopt = Some(AdoptDialog {
                site: h.site.clone().or_else(|| self.active_site()),
                host: h,
                form,
                busy: false,
                error: None,
            });
        }
        if let Some(h) = connect {
            let site = self.site_for(&h);
            self.onboarding = Some(Onboarding::new(Some(&h), site));
        }
    }

    /// Confirm a one-time scan: what is sent, to which addresses, and that
    /// nothing on the devices changes.
    pub(super) fn scan_window(&mut self, ctx: &egui::Context) {
        let Some(o) = self.scan_confirm.clone() else {
            return;
        };
        let mut go = None;
        let modal = kit::modal(ctx, "scan-once", 460.0, |ui| {
            kit::modal_title(ui, &format!("Scan {} once?", o.cidr), "");
            for line in [
                format!(
                    "LabLink sends a ping and an SSH port check to each of the {} addresses on {}, part of {}.",
                    o.hosts, o.network, o.site_name
                ),
                "This happens once. Background scanning stays as it is.".to_string(),
                "Nothing is changed on any device, and nothing is trusted.".to_string(),
                "Devices that do not answer will not appear.".to_string(),
            ] {
                kit::bullet(ui, line);
            }
            kit::modal_actions(ui, |ui| {
                if ui.add(kit::primary("Scan once")).clicked() {
                    go = Some(true);
                }
                if ui.add(kit::button("Cancel")).clicked() {
                    go = Some(false);
                }
            });
        });
        if modal.should_close() && go.is_none() {
            go = Some(false);
        }
        match go {
            Some(true) => {
                self.scan_confirm = None;
                self.start_scan(o);
            }
            Some(false) => self.scan_confirm = None,
            None => {}
        }
    }

    pub(super) fn adopt_window(&mut self, ctx: &egui::Context) {
        let Some(dlg) = self.adopt.as_mut() else {
            return;
        };
        // Names only need to be unique within the chosen site.
        let existing: Vec<String> = self
            .devices
            .iter()
            .filter(|d| Some(&d.site) == dlg.site.as_ref())
            .map(|d| d.name.clone())
            .collect();
        let form_err = dlg.form.error(&existing);
        let sites: Vec<(String, String)> = self
            .sites
            .iter()
            .map(|s| (s.id.clone(), s.name.clone()))
            .collect();
        let mut send = false;
        let mut cancel = false;
        let modal = kit::modal(ctx, "adopt", 480.0, |ui| {
            kit::modal_title(
                ui,
                "Track this device",
                "LabLink watches whether it answers. Nothing is trusted and no login is made.",
            );
            let f = &mut dlg.form;
            kit::field(ui, "Name", &mut f.name, "e.g. bench-pc");
            if !f.name.is_empty() {
                if let Some(e) = &form_err {
                    kit::status_line(ui, Level::Bad, e);
                }
            }
            if sites.len() > 1 {
                let site = &mut dlg.site;
                kit::setting(ui, "Site", "", |ui| {
                    let shown = site
                        .as_ref()
                        .and_then(|id| sites.iter().find(|(i, _)| i == id))
                        .map_or("Choose".to_string(), |(_, n)| n.clone());
                    kit::combo_name(
                        kit::combo("adopt_site")
                            .selected_text(shown)
                            .width(200.0)
                            .show_ui(ui, |ui| {
                                for (id, n) in &sites {
                                    ui.selectable_value(site, Some(id.clone()), n);
                                }
                            }),
                        "Site",
                    );
                });
            }
            kit::setting(ui, "Type", "", |ui| {
                details::profile_choice(ui, "adopt_profile", &mut f.profile)
            });
            if f.profile == Some(Profile::NetworkOnly) {
                f.ssh = false;
            }
            kit::disclosure(ui, "adopt-more", "More options", false, |ui| {
                kit::field(ui, "Name shown", &mut f.label, "Optional");
                ui.add_enabled_ui(f.profile.is_none_or(|p| p.uses_ssh()), |ui| {
                    kit::toggle(
                        ui,
                        &mut f.ssh,
                        "It runs an SSH server",
                        "LabLink may log in after you verified its identity.",
                    );
                });
                ui.add_enabled_ui(f.ssh, |ui| {
                    kit::field(
                        ui,
                        "SSH username",
                        &mut f.username,
                        "From your SSH configuration",
                    );
                });
            });
            kit::disclosure(ui, "adopt-host", "Technical details", false, |ui| {
                kit::fact_mono(ui, "IP", &dlg.host.ip);
                host_fact_rows(ui, &dlg.host);
            });
            if let Some(e) = &dlg.error {
                kit::notice(ui, Level::Bad, e, false);
            }
            kit::modal_actions(ui, |ui| {
                let ok = form_err.is_none() && !dlg.busy;
                send = ui.add_enabled(ok, kit::primary("Add device")).clicked();
                cancel = ui.add(kit::button("Cancel")).clicked();
                if dlg.busy {
                    ui.spinner();
                }
            });
        });
        if send {
            dlg.busy = true;
            dlg.error = None;
            let (label, username, profile, ssh) = dlg.form.request();
            self.worker.send(Cmd::Adopt {
                ip: dlg.host.ip.clone(),
                name: dlg.form.name.trim().to_string(),
                label,
                username,
                profile,
                ssh,
                site: dlg.site.clone(),
            });
        } else if cancel || (modal.should_close() && !dlg.busy) {
            self.adopt = None;
        }
    }

    pub(super) fn remove_window(&mut self, ctx: &egui::Context) {
        let Some(dlg) = self.remove.as_mut() else {
            return;
        };
        let mut choice = None;
        let modal = kit::modal(ctx, "remove-device", 480.0, |ui| {
            kit::modal_title(ui, &format!("Remove {}?", dlg.title), "");
            for line in removal_consequences(dlg.configured) {
                kit::bullet(ui, line);
            }
            if dlg.monitoring {
                ui.add_space(4.0);
                kit::small(
                    ui,
                    "To only stop checking it, turn monitoring off. It stays listed and trusted.",
                );
            }
            if let Some(e) = &dlg.error {
                kit::notice(ui, Level::Bad, &format!("Not removed. {e}"), false);
            }
            kit::modal_actions(ui, |ui| {
                if dlg.busy {
                    kit::busy(ui, "Removing\u{2026}");
                    return;
                }
                if ui.add(kit::danger("Remove device")).clicked() {
                    choice = Some(RemoveChoice::Remove);
                }
                if ui.add(kit::button("Cancel")).clicked() {
                    choice = Some(RemoveChoice::Cancel);
                }
                if dlg.monitoring && ui.add(kit::ghost("Turn monitoring off")).clicked() {
                    choice = Some(RemoveChoice::DisableMonitoring);
                }
            });
        });
        if modal.should_close() && !dlg.busy && choice.is_none() {
            choice = Some(RemoveChoice::Cancel);
        }
        match choice {
            Some(RemoveChoice::Cancel) => self.remove = None,
            Some(RemoveChoice::DisableMonitoring) => {
                let device = dlg.device.clone();
                self.remove = None;
                self.apply_changes(
                    &device,
                    DeviceChanges {
                        monitoring: Some(false),
                        ..Default::default()
                    },
                );
            }
            Some(RemoveChoice::Remove) => {
                dlg.busy = true;
                dlg.error = None;
                self.worker.send(Cmd::Remove {
                    device: dlg.device.clone(),
                    config: self.config_path.clone(),
                });
            }
            None => {}
        }
    }
}

enum HostAction {
    Connect,
    Track,
}

fn host_card(ui: &mut egui::Ui, h: &DiscoveredHost) -> Option<HostAction> {
    let mut action = None;
    kit::card(ui, |ui| {
        let (word, level) = scan::host_state(h);
        let name = h.hostname.clone().unwrap_or_else(|| h.ip.clone());
        let mut about = vec![];
        if h.hostname.is_some() {
            about.push(h.ip.clone());
        }
        about.extend(h.network_name.clone());
        about.push(word);
        // Not ready to connect is said by the text; color is for faults.
        let icon = if level == Level::Good {
            Icon::Device
        } else {
            Icon::Network
        };
        kit::row_head(ui, icon, &name, &about.join("  \u{b7}  "), |ui| {
            kit::more_menu(ui, "More options for this device", |ui| {
                if kit::menu_item(ui, Icon::Eye, "Track without SSH\u{2026}", true) {
                    action = Some(HostAction::Track);
                }
                if kit::menu_item(ui, Icon::Copy, "Copy address", true) {
                    ui.ctx().copy_text(h.ip.clone());
                }
            });
            if ui.add(kit::button("Connect")).clicked() {
                action = Some(HostAction::Connect);
            }
        });
        host_facts(ui, h);
    });
    action
}

fn host_facts(ui: &mut egui::Ui, h: &DiscoveredHost) {
    kit::disclosure(ui, ("host", &h.ip), "Details", false, |ui| {
        host_fact_rows(ui, h)
    });
}

fn host_fact_rows(ui: &mut egui::Ui, h: &DiscoveredHost) {
    kit::fact_text(ui, "Hostname", h.hostname.as_deref().unwrap_or("-"));
    kit::fact_mono(ui, "MAC", h.mac.as_deref().unwrap_or("-"));
    kit::fact_text(ui, "SSH port", view::plain(view::port_word(h.ssh_port)));
    kit::fact_text(
        ui,
        "Network",
        format!(
            "{} {}",
            h.network_name.as_deref().unwrap_or("-"),
            h.interface
                .as_deref()
                .map(|i| format!("({i})"))
                .unwrap_or_default()
        ),
    );
    kit::fact_text(ui, "Seen by", h.sources.join(", "));
    if !h.fingerprints.is_empty() {
        kit::fact_mono(ui, "Fingerprints", h.fingerprints.join("\n"));
    }
    if let Some(n) = &h.note {
        kit::fact_text(ui, "Note", n);
    }
}
