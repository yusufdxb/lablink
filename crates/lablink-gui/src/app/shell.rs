//! The frame around every page: navigation, site choice, messages, and what
//! is shown while the background service does not answer.
use super::*;

/// Below this window width the sidebar shows icons only.
const RAIL_BELOW: f32 = 900.0;

/// The navigation, in order; Ctrl/Cmd+1.. follow it.
pub(super) const NAV: [(Tab, Icon, &str); 7] = [
    (Tab::Devices, Icon::Device, "Devices"),
    (Tab::Discover, Icon::Search, "Discover"),
    (Tab::Ros, Icon::Ros, "ROS Connect"),
    (Tab::Files, Icon::Folder, "Files"),
    (Tab::Health, Icon::Pulse, "Health"),
    (Tab::Sites, Icon::Pin, "Sites"),
    (Tab::Settings, Icon::Sliders, "Settings"),
];

impl App {
    pub(super) fn go(&mut self, tab: Tab) {
        if tab == Tab::Devices && self.tab == Tab::Devices {
            // The page is already open: back to the list.
            self.selected = None;
        }
        self.tab = tab;
        match tab {
            Tab::Discover => self.worker.send(Cmd::Discovered),
            Tab::Ros => self.worker.send(Cmd::Ros(ros::Cmd::Load)),
            Tab::Settings | Tab::Sites => {
                self.open_settings();
                self.worker.send(Cmd::Sites);
            }
            _ => self.refresh(),
        }
    }

    pub(super) fn open_settings(&mut self) {
        if self.settings.is_none() {
            self.settings = Some(Settings::load(self.config_path.clone()));
        }
        self.worker.send(Cmd::Service);
    }

    pub(super) fn sidebar(&mut self, ui: &mut egui::Ui) {
        let rail = ui.ctx().content_rect().width() < RAIL_BELOW;
        let p = crate::theme::pal(ui);
        egui::Panel::left("navigation")
            .resizable(false)
            .exact_size(if rail { 68.0 } else { 224.0 })
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.panel)
                    .inner_margin(egui::Margin::symmetric(14, 18)),
            )
            .show(ui, |ui| {
                self.brand(ui, rail);
                ui.add_space(14.0);
                self.site_selector(ui, rail);
                ui.add_space(10.0);
                let room = (ui.available_height() - 34.0).max(80.0);
                egui::ScrollArea::vertical()
                    .id_salt("nav")
                    .max_height(room)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        for (tab, icon, name) in NAV {
                            if tab == Tab::Ros && !self.ros_enabled() {
                                continue;
                            }
                            if kit::nav_item(ui, icon, name, self.tab == tab, rail).clicked() {
                                self.go(tab);
                            }
                        }
                    });
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    self.service_line(ui, rail);
                });
            });
    }

    fn brand(&mut self, ui: &mut egui::Ui, rail: bool) {
        if self.logo.is_none() {
            if let Ok(icon) = eframe::icon_data::from_png_bytes(crate::LOGO_PNG) {
                let img = egui::ColorImage::from_rgba_unmultiplied(
                    [icon.width as usize, icon.height as usize],
                    &icon.rgba,
                );
                self.logo = Some(
                    ui.ctx()
                        .load_texture("lablink-logo", img, Default::default()),
                );
            }
        }
        ui.horizontal(|ui| {
            ui.add_space(if rail { 6.0 } else { 8.0 });
            if let Some(t) = &self.logo {
                ui.add(
                    egui::Image::new(t)
                        .fit_to_exact_size(egui::vec2(26.0, 26.0))
                        .alt_text("LabLink logo"),
                );
            }
            if !rail {
                ui.label(RichText::new("LabLink").font(crate::theme::semibold(17.0)));
            }
        });
    }

    /// One quiet line: does the service answer, and which one is it.
    fn service_line(&self, ui: &mut egui::Ui, rail: bool) {
        let p = crate::theme::pal(ui);
        let (color, text, more) = match (&self.daemon_version, self.daemon_uptime_s) {
            (Some(v), Some(up)) => (
                p.good,
                "Service running",
                format!("lablinkd {v}, up {}", format_age(up * 1000)),
            ),
            _ if self.poll_error.is_some() => (
                p.bad,
                "Service not running",
                "lablinkd does not answer".into(),
            ),
            _ => (p.muted, "Connecting", "Waiting for lablinkd".into()),
        };
        ui.horizontal(|ui| {
            ui.add_space(if rail { 14.0 } else { 8.0 });
            kit::dot(ui, color);
            if !rail {
                ui.label(RichText::new(text).size(12.5).color(p.muted));
            }
        })
        .response
        .on_hover_text(if rail {
            format!("{text}: {more}")
        } else {
            more
        });
    }

    /// Site selector: a site (choosing one = manual override), automatic
    /// detection, all sites, or manage them.
    fn site_selector(&mut self, ui: &mut egui::Ui, rail: bool) {
        if self.sites.is_empty() {
            return;
        }
        let active: Vec<&SiteStatus> = self
            .sites
            .iter()
            .filter(|s| s.state == SiteState::Active)
            .collect();
        let current = match (&self.view, active.as_slice()) {
            (SiteView::All, _) => "All sites".to_string(),
            (SiteView::Site(id), _) => format!("{} (viewing)", self.site_name(id)),
            (_, [one]) => one.name.clone(),
            (_, []) => "No active site".to_string(),
            (_, many) => many
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(" + "),
        };
        let mut choose: Option<Option<String>> = None;
        let mut view: Option<SiteView> = None;
        let mut manage = false;
        let all = self.view == SiteView::All;
        let menu = |ui: &mut egui::Ui| {
            ui.set_min_width(210.0);
            for s in &self.sites {
                let text = format!("{}  \u{b7}  {}", s.name, site_state_text(s));
                // One highlighted row: the view when showing all sites,
                // otherwise the mode in effect.
                let on = !all && self.site_mode == SiteMode::Manual(s.id.clone());
                if ui
                    .selectable_label(on, text)
                    .on_hover_text("Use this site instead of detecting it")
                    .clicked()
                {
                    choose = Some(Some(s.id.clone()));
                    view = Some(SiteView::Current);
                }
            }
            kit::divider(ui);
            if ui
                .selectable_label(
                    !all && self.site_mode == SiteMode::Auto,
                    "Detect automatically",
                )
                .on_hover_text("Recognize the site from its networks (the default)")
                .clicked()
            {
                choose = Some(None);
                view = Some(SiteView::Current);
            }
            if ui.selectable_label(all, "All sites").clicked() {
                view = Some(SiteView::All);
            }
            if ui.selectable_label(false, "Manage sites\u{2026}").clicked() {
                manage = true;
            }
        };
        if rail {
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                let r = kit::icon_button(ui, Icon::Pin, &format!("Site: {current}"));
                egui::Popup::menu(&r).show(menu);
            });
        } else {
            let w = ui.available_width() - 2.0;
            kit::combo_name(
                kit::combo("site_selector")
                    .selected_text(current)
                    .width(w)
                    .truncate()
                    .show_ui(ui, menu),
                "Site shown",
            );
        }
        if let Some(c) = choose {
            self.worker.send(Cmd::SetSiteMode(c));
        }
        if let Some(v) = view {
            self.view = v;
            self.selected = None;
            self.tab = Tab::Devices;
        }
        if manage {
            self.go(Tab::Sites);
        }
    }

    /// Things that concern every page, above it.
    pub(super) fn top_notices(&mut self, ui: &mut egui::Ui) {
        let down = self.poll_error.as_ref().is_some_and(|f| f.unavailable);
        let compact_down = down && matches!(self.tab, Tab::Sites | Tab::Settings);
        let error = self
            .poll_error
            .as_ref()
            .filter(|f| !f.unavailable)
            .map(|f| f.message.clone());
        if self.daemon_build_warning.is_none() && error.is_none() && !compact_down {
            return;
        }
        egui::Panel::top("notices")
            .show_separator_line(false)
            .frame(egui::Frame::new().inner_margin(egui::Margin {
                left: 32,
                right: 32,
                top: 16,
                bottom: 0,
            }))
            .show(ui, |ui| {
                if let Some(w) = &self.daemon_build_warning {
                    let msg = format!(
                        "The LabLink service is from another version. Restart it from Settings to continue.{}{w}",
                        view::DETAILS
                    );
                    kit::notice(ui, Level::Warn, &msg, false);
                }
                if let Some(e) = error {
                    let msg = format!(
                        "The LabLink service answered with an error.{}{e}",
                        view::DETAILS
                    );
                    kit::notice(ui, Level::Bad, &msg, false);
                }
                if compact_down {
                    kit::notice(
                        ui,
                        Level::Warn,
                        "The LabLink service is not running, so nothing is being checked right now.",
                        false,
                    );
                }
            });
    }

    /// What just happened, in the corner; good news leaves by itself.
    pub(super) fn toast(&mut self, ctx: &egui::Context) {
        let Some(t) = &self.toast else { return };
        const STAY: std::time::Duration = std::time::Duration::from_secs(9);
        if t.ok {
            match STAY.checked_sub(t.at.elapsed()) {
                Some(left) => ctx.request_repaint_after(left),
                None => {
                    self.toast = None;
                    return;
                }
            }
        }
        let (level, msg) = (if t.ok { Level::Good } else { Level::Bad }, t.text.clone());
        let width = (ctx.content_rect().width() - 40.0).min(400.0);
        let gone = egui::Area::new(egui::Id::unique("toast"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::RIGHT_BOTTOM, [-20.0, -20.0])
            .show(ctx, |ui| {
                ui.set_width(width);
                kit::notice(ui, level, &msg, true)
            })
            .inner;
        if gone {
            self.toast = None;
        }
    }

    /// What does not work, what is safe, and the one button that fixes it.
    pub(super) fn daemon_down(&mut self, ui: &mut egui::Ui) {
        let no_config = lablink_setup::init::needs_setup(&self.config_path);
        let mut act: Option<&'static str> = None;
        let mut setup = false;
        kit::page(ui, "down", 640.0, |ui| {
            ui.add_space(40.0);
            if no_config {
                kit::empty(
                    ui,
                    Icon::Home,
                    "LabLink is not set up yet",
                    "Setup takes about a minute. Nothing is scanned or trusted without your say.",
                    |ui| setup = ui.add(kit::primary("Set up LabLink")).clicked(),
                );
                return;
            }
            let (button, action, detail) = match &self.service {
                Some(s) if !s.systemd => (None, "", view::service_unmanaged().to_string()),
                Some(s) if s.unit.is_none() => (
                    Some("Install and start"),
                    "install",
                    "The background service is not installed.".to_string(),
                ),
                Some(s) => (
                    Some("Start service"),
                    "start",
                    match &s.last_message {
                        Some(m) => format!(
                            "The service is {} and does not answer. Its last message: {m}",
                            s.active
                        ),
                        None => format!(
                            "The service is {} ({}).",
                            s.active,
                            view::service_log_hint()
                        ),
                    },
                ),
                None => (None, "", "Checking the service\u{2026}".to_string()),
            };
            let busy = self.service_busy;
            kit::empty(
                ui,
                Icon::Moon,
                "The LabLink service is not running",
                "Nothing is being checked right now. Your devices, trusted identities and history are safe.",
                |ui| {
                    if let Some(b) = button {
                        if ui.add_enabled(!busy, kit::primary(b)).clicked() {
                            act = Some(action);
                        }
                    }
                    if busy {
                        ui.spinner();
                    }
                },
            );
            kit::disclosure(
                ui,
                "down-details",
                "Technical details",
                self.service.as_ref().is_some_and(|s| !s.systemd),
                |ui| {
                    kit::code_block(ui, &detail);
                    kit::small(
                        ui,
                        format!(
                            "Data is kept in {}",
                            lablink_core::paths::default_state_dir().display()
                        ),
                    );
                },
            );
        });
        if setup {
            self.open_wizard();
        }
        if let Some(a) = act {
            self.service_busy = true;
            self.worker.send(Cmd::ServiceControl(a));
        }
    }

    /// Ctrl/Cmd+1..7 for the pages, Ctrl/Cmd+comma for Settings, Ctrl/Cmd+R
    /// or F5 to refresh, Escape to leave a device. On macOS the menu bar
    /// takes its own keys first (see `macos.rs`).
    pub(super) fn shortcuts(&mut self, ctx: &egui::Context) {
        use egui::{Key, Modifiers};
        const KEYS: [Key; 7] = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
        ];
        if self.dialog_open() {
            return;
        }
        for (k, (tab, ..)) in KEYS.into_iter().zip(NAV) {
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, k))
                && (tab != Tab::Ros || self.ros_enabled())
            {
                self.go(tab);
            }
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::Comma)) {
            self.go(Tab::Settings);
        }
        if ctx.input_mut(|i| {
            i.consume_key(Modifiers::COMMAND, Key::R) || i.consume_key(Modifiers::NONE, Key::F5)
        }) {
            self.refresh();
        }
        let typing = ctx.memory(|m| m.focused().is_some());
        if self.tab == Tab::Devices
            && self.selected.is_some()
            && !typing
            && !egui::Popup::is_any_open(ctx)
            && ctx.input(|i| i.key_pressed(Key::Escape))
        {
            self.selected = None;
        }
    }
}
