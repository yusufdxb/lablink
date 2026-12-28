//! The device overview, and all sites at a glance.
use super::*;

impl App {
    pub(super) fn devices_page(&mut self, ui: &mut egui::Ui) {
        if self.view == SiteView::All {
            self.all_sites_view(ui);
            return;
        }
        let mut shown = self.visible_devices();
        // Devices at hand first, then those a tailnet reaches: usable ones,
        // those that need something, and at the end what is offline.
        let rank = |d: &DeviceStatus| match (self.is_remote(d), view::connected(d), d.color) {
            (false, ..) => 0,
            (_, true, Color::Green) => 1,
            (_, true, _) => 2,
            _ => 3,
        };
        shown.sort_by_key(rank);
        let mut action = None;
        let mut goto: Option<SiteView> = None;
        let mut use_site = None;
        let mut discover = false;
        let mut by_address = false;
        let sites: Vec<SiteStatus> = match &self.view {
            SiteView::Current => self
                .sites
                .iter()
                .filter(|s| s.state != SiteState::Away)
                .cloned()
                .collect(),
            SiteView::Site(id) => self.sites.iter().filter(|s| &s.id == id).cloned().collect(),
            SiteView::All => vec![],
        };
        kit::page(ui, "devices", 860.0, |ui| {
            if let SiteView::Site(_) = &self.view {
                if ui
                    .add(kit::ghost("Current site").icon(Icon::ChevronLeft).small())
                    .clicked()
                {
                    goto = Some(SiteView::Current);
                }
                ui.add_space(4.0);
            }
            let title = match (&self.view, sites.as_slice()) {
                (SiteView::Site(_), [one]) => one.name.clone(),
                _ => "Devices".to_string(),
            };
            let nothing = shown.is_empty();
            kit::header(ui, &title, &self.summary(&shown, &sites), |ui| {
                if !nothing
                    && ui
                        .add(kit::primary("Add device").icon(Icon::Plus))
                        .clicked()
                {
                    discover = true;
                }
                if kit::icon_button(ui, Icon::Refresh, "Refresh").clicked() {
                    self.refresh();
                }
            });
            for s in &sites {
                if s.contested {
                    kit::notice(ui, Level::Warn, &format!("{} was detected, but another site matches this network too. Choose your site in the sidebar if this is wrong.", s.name), false);
                }
                if let (SiteView::Site(_), true) = (&self.view, s.state != SiteState::Active) {
                    kit::card(ui, |ui| {
                        kit::setting(
                            ui,
                            "You are browsing another site",
                            "Its devices are not checked while you are elsewhere.",
                            |ui| {
                                if ui.add(kit::button("Use this site")).clicked() {
                                    use_site = Some(s.id.clone());
                                }
                            },
                        );
                    });
                }
            }
            if !self.polled {
                kit::card(ui, |ui| kit::busy(ui, "Loading your devices\u{2026}"));
                return;
            }
            let anywhere = shown.iter().any(|d| self.is_remote(d));
            if anywhere && sites.is_empty() && !self.sites.is_empty() {
                kit::muted(ui, "You are not at a known site, so nothing on its networks is checked. These devices are reached through Tailscale, from anywhere.");
                ui.add_space(8.0);
            } else if sites.is_empty() && !self.sites.is_empty() {
                kit::empty(ui, Icon::Pin, "You are not at a known site", "LabLink does not recognize this network, so it checks no device and reports none as failed. If you are at one of your sites, choose it in the sidebar.", |_| {});
            } else if nothing {
                kit::empty(
                    ui,
                    Icon::Device,
                    "Add your first device",
                    "LabLink finds computers and robots on the networks you allowed. You verify each one once, then connect by name.",
                    |ui| {
                        discover = ui.add(kit::primary("Discover devices").icon(Icon::Search)).clicked();
                        by_address = ui.add(kit::button("Enter an address")).clicked();
                    },
                );
            }
            let mut remote = false;
            for d in &shown {
                if self.is_remote(d) && !remote && !matches!(self.view, SiteView::Site(_)) {
                    remote = true;
                    kit::section(ui, "Through Tailscale");
                }
                if let Some(a) = card(
                    ui,
                    d,
                    &self.devices,
                    self.on_demand(&d.id),
                    self.ros_enabled(),
                    self.is_remote(d),
                ) {
                    action = Some((a, d.id.clone()));
                }
            }
            // Other sites: summarized, never as failures.
            let others: Vec<&SiteStatus> = self
                .sites
                .iter()
                .filter(|s| match &self.view {
                    SiteView::Current => s.state == SiteState::Away,
                    SiteView::Site(id) => &s.id != id,
                    SiteView::All => false,
                })
                .collect();
            if !others.is_empty() {
                kit::section(ui, "Other sites");
                for s in others {
                    if site_card(ui, s).clicked() {
                        goto = Some(SiteView::Site(s.id.clone()));
                    }
                }
            }
        });
        if discover {
            self.go(Tab::Discover);
        }
        if by_address {
            self.connect_by_address();
        }
        if let Some(id) = use_site {
            self.worker.send(Cmd::SetSiteMode(Some(id)));
            self.view = SiteView::Current;
        }
        match action {
            Some((CardAction::Details, id)) => {
                self.select(id);
                // Lay out the device's page now, not at the next poll.
                ui.ctx().request_repaint();
            }
            Some((CardAction::Files, id)) => {
                self.files.open(id);
                self.tab = Tab::Files;
            }
            Some((CardAction::Terminal, id)) => self.open_terminal(&["ssh", &id]),
            Some((CardAction::Ros, id)) => self.open_ros(id),
            None => {}
        }
        if let Some(v) = goto {
            self.view = v;
        }
    }

    /// "Site Alpha, detected automatically. 3 devices, 2 ready." An identity
    /// mismatch is always said.
    fn summary(&self, shown: &[DeviceStatus], sites: &[SiteStatus]) -> String {
        if !self.polled {
            return String::new();
        }
        let count = |f: &dyn Fn(&DeviceStatus) -> bool| shown.iter().filter(|d| f(d)).count();
        let mut out = vec![];
        if matches!(self.view, SiteView::Current) && !sites.is_empty() {
            let names: Vec<&str> = sites.iter().map(|s| s.name.as_str()).collect();
            out.push(names.join(" + "));
        }
        if !shown.is_empty() {
            out.push(match shown.len() {
                1 => "1 device".into(),
                n => format!("{n} devices"),
            });
            out.push(format!("{} ready", count(&|d| d.color == Color::Green)));
            let off = count(&|d| !view::connected(d));
            if off > 0 {
                out.push(format!("{off} offline"));
            }
            let changed = count(&|d| d.identity == IdentityState::Mismatch);
            if changed > 0 {
                out.push(format!("{changed} with a changed identity"));
            }
        }
        out.join("  \u{b7}  ")
    }

    pub(super) fn open_ros(&mut self, id: String) {
        self.ros.device = Some(id);
        self.worker.send(Cmd::Ros(ros::Cmd::Load));
        self.tab = Tab::Ros;
    }

    /// Every site at a glance; sites you are away from are never failures.
    fn all_sites_view(&mut self, ui: &mut egui::Ui) {
        let mut goto = None;
        kit::page(ui, "all-sites", 860.0, |ui| {
            kit::header(
                ui,
                "All sites",
                "Devices are checked only at the site you are at. The others are away, not failed.",
                |_| {},
            );
            for s in &self.sites {
                if site_card(ui, s).clicked() {
                    goto = Some(SiteView::Site(s.id.clone()));
                }
            }
        });
        if let Some(v) = goto {
            self.view = v;
        }
    }
}

fn site_card(ui: &mut egui::Ui, s: &SiteStatus) -> egui::Response {
    let c = s.devices;
    let mut about = vec![match c.total {
        1 => "1 device".to_string(),
        n => format!("{n} devices"),
    }];
    let remote = s.state == SiteState::Away && c.total > c.gray;
    if (s.state == SiteState::Active || remote) && c.total > 0 {
        about.push(format!("{} ready", c.green));
        if c.yellow + c.red > 0 {
            about.push(format!("{} need attention", c.yellow + c.red));
        }
    }
    about.extend(s.networks.iter().map(|n| {
        if n.attached {
            format!("{} (connected)", n.cidr)
        } else {
            n.cidr.clone()
        }
    }));
    kit::card_button(
        ui,
        ("site", &s.id),
        &format!("Show devices of {}", s.name),
        |ui| {
            kit::row_head(ui, Icon::Pin, &s.name, &about.join("  \u{b7}  "), |ui| {
                let c = crate::theme::pal(ui).muted;
                kit::glyph(ui, Icon::ChevronRight, 16.0, c);
                let (word, level) = site_readiness(s);
                kit::pill(ui, level, word);
            });
        },
    )
}

#[derive(Clone, Copy)]
enum CardAction {
    Details,
    Files,
    Terminal,
    Ros,
}

/// One device. `all` tells whether its name exists at several sites.
fn card(
    ui: &mut egui::Ui,
    d: &DeviceStatus,
    all: &[DeviceStatus],
    on_demand: bool,
    ros: bool,
    remote: bool,
) -> Option<CardAction> {
    let mut action = None;
    let twice = all
        .iter()
        .filter(|o| view::display_name(o) == view::display_name(d))
        .count()
        > 1;
    let name = if twice {
        format!("{} ({})", view::display_name(d), d.site_name)
    } else {
        view::display_name(d).to_string()
    };
    let mut about = vec![view::hardware(d).to_string()];
    match (&d.ip, &d.via) {
        (Some(ip), Some(g)) => about.push(format!("{ip} through {g}")),
        (Some(ip), None) => about.push(ip.clone()),
        (None, _) => {
            if d.last_seen_ms.is_some() {
                about.push(view::last_seen_text(d.last_seen_ms));
            }
        }
    }
    if remote {
        about.extend(view::tailnet_text(d));
        if !view::connected(d) && d.last_seen_ms.is_some() {
            about.push(view::last_seen_text(d.last_seen_ms));
        }
    }
    let r = kit::card_button(ui, ("device", &d.id), &format!("Open {name}"), |ui| {
        let (word, level) = view::presence(d, on_demand);
        let wide = ui.available_width() > 520.0;
        kit::row_head(
            ui,
            view::device_icon(d),
            &name,
            &about.join("  \u{b7}  "),
            |ui| {
                let c = crate::theme::pal(ui).muted;
                kit::glyph(ui, Icon::ChevronRight, 16.0, c);
                let answers = d.network == lablink_core::model::NetworkState::Online;
                if files_device_ready(d) && answers && wide {
                    if ros && kit::icon_button(ui, Icon::Ros, "Connect ROS").clicked() {
                        action = Some(CardAction::Ros);
                    }
                    if kit::icon_button(ui, Icon::Folder, "Open files").clicked() {
                        action = Some(CardAction::Files);
                    }
                    if kit::icon_button(ui, Icon::Terminal, "Open terminal").clicked() {
                        action = Some(CardAction::Terminal);
                    }
                    ui.add_space(4.0);
                }
                kit::pill(ui, level, word);
            },
        );
        // What to do, only when there is something to do.
        if !matches!(level, Level::Good | Level::Neutral) {
            if let Some(e) = explain::explain(d) {
                kit::divider(ui);
                kit::small(ui, view::plain_problem(d, &e).1);
            }
        }
    });
    if action.is_none() && r.clicked() {
        action = Some(CardAction::Details);
    }
    action
}
