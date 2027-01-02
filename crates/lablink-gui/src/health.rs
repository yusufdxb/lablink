//! Health page: `lablink doctor` for people. Results come from the shared
//! `lablink_core::doctor` crate (the same read-only checks as the CLI); this module
//! only lays them out, next to the daemon's live colors.

use crate::flow;
use crate::icons::Icon;
use crate::kit;
use crate::theme::pal;
use crate::view::{self, Level};
use crate::worker::Fail;
use eframe::egui;
use lablink_core::model::DeviceStatus;

/// The latest doctor run (all devices or one).
#[derive(Default)]
pub struct DoctorPanel {
    /// "all" or a device id (`site/name`).
    pub scope: String,
    pub busy: bool,
    pub result: Option<Result<Box<lablink_core::doctor::Report>, Fail>>,
    /// Keeps the last full run while a single device is re-checked.
    pub last_all: Option<Box<lablink_core::doctor::Report>>,
}

impl DoctorPanel {
    /// The latest result row for `device`: the newest run first, then the
    /// last full run.
    /// `id` is the device's `site/name`.
    pub fn device(&self, id: &str) -> Option<&lablink_core::doctor::DeviceReport> {
        self.result
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .and_then(|r| r.devices.iter().find(|d| d.id == id))
            .or_else(|| {
                self.last_all
                    .as_ref()
                    .and_then(|r| r.devices.iter().find(|d| d.id == id))
            })
    }

    pub fn finished(&mut self, scope: String, r: Result<Box<lablink_core::doctor::Report>, Fail>) {
        if scope != self.scope {
            return;
        }
        self.busy = false;
        if let (Ok(rep), "all") = (&r, scope.as_str()) {
            self.last_all = Some(rep.clone());
        }
        self.result = Some(r);
    }
}

pub enum Action {
    RunAll,
    RunOne(String),
    Select(String),
}

/// The result of all checks of one device, in words.
pub fn overall(r: &lablink_core::doctor::DeviceReport) -> (&'static str, Level) {
    if r.expected_off {
        return ("Asleep or off", Level::Neutral);
    }
    match view::color_level(r.color) {
        Level::Good => ("Healthy", Level::Good),
        Level::Warn => ("Has warnings", Level::Warn),
        Level::Bad => ("Has problems", Level::Bad),
        Level::Neutral => ("Not checked", Level::Neutral),
    }
}

/// One device's checks: what was looked at, how it is, what was measured.
pub fn check_rows(ui: &mut egui::Ui, d: &lablink_core::doctor::DeviceReport) {
    for row in &flow::doctor_rows(d) {
        kit::fact(ui, &row.label, |ui| {
            kit::status_line(ui, row.level, view::plain(row.word));
            if !row.detail.is_empty() {
                kit::small(ui, &row.detail);
            }
        });
    }
}

/// `live`: each device and whether it may be asleep.
pub fn ui(ui: &mut egui::Ui, panel: &DoctorPanel, live: &[(DeviceStatus, bool)]) -> Option<Action> {
    kit::page(ui, "health", 860.0, |ui| body(ui, panel, live))
}

fn body(ui: &mut egui::Ui, panel: &DoctorPanel, live: &[(DeviceStatus, bool)]) -> Option<Action> {
    let mut action = None;
    kit::header(
        ui,
        "Health",
        "Disk, temperature, GPU, ROS and more. Checks only read; they change nothing.",
        |ui| {
            if ui
                .add_enabled(
                    !panel.busy && !live.is_empty(),
                    kit::primary("Check all devices").icon(Icon::Pulse),
                )
                .clicked()
            {
                action = Some(Action::RunAll);
            }
        },
    );
    if live.is_empty() {
        kit::empty(
            ui,
            Icon::Pulse,
            "Nothing to check yet",
            "Add a device and verify its identity. Its health then appears here.",
            |_| {},
        );
        return action;
    }
    if panel.busy {
        kit::card(ui, |ui| {
            kit::busy(
                ui,
                if panel.scope == "all" {
                    "Checking all devices. This takes up to 25 seconds\u{2026}".to_string()
                } else {
                    format!("Checking {}\u{2026}", panel.scope)
                },
            )
        });
    }
    if let Some(Err(f)) = &panel.result {
        kit::notice(ui, Level::Bad, &f.message, false);
    }
    let report = panel
        .result
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .filter(|r| panel.scope == "all" || r.devices.len() > 1)
        .map(|r| r.as_ref())
        .or(panel.last_all.as_deref());
    if let Some(r) = report {
        let (text, level) = flow::verdict(r);
        kit::notice(ui, level, text, false);
    }
    let all: Vec<DeviceStatus> = live.iter().map(|(d, _)| d.clone()).collect();
    for (d, on_demand) in live {
        let checked = panel.device(&d.id);
        kit::card(ui, |ui| {
            let mut about = vec![view::hardware(d).to_string()];
            if let Some(c) = checked.filter(|c| !c.expected_off) {
                about.push(lablink_core::doctor::Tally::of(&c.checks).to_string());
            }
            kit::row_head(
                ui,
                view::device_icon(d),
                &view::unique_name(d, &all),
                &about.join("  \u{b7}  "),
                |ui| {
                    kit::more_menu(ui, "More health actions", |ui| {
                        if kit::menu_item(ui, Icon::Refresh, "Check this device", !panel.busy) {
                            action = Some(Action::RunOne(d.id.clone()));
                        }
                        if kit::menu_item(ui, Icon::Device, "Open device", true) {
                            action = Some(Action::Select(d.id.clone()));
                        }
                    });
                    // What the checks found, else what the daemon sees.
                    let (word, level) =
                        checked.map_or_else(|| view::presence(d, *on_demand), overall);
                    kit::pill(ui, level, word);
                },
            );
            let faulty = checked
                .is_some_and(|c| !c.expected_off && c.color != lablink_core::model::Color::Green);
            if let Some(c) = checked.filter(|c| !c.checks.is_empty()) {
                kit::disclosure(ui, ("health", &d.id, faulty), "Results", faulty, |ui| {
                    check_rows(ui, c)
                });
            }
            let asleep = view::presence(d, *on_demand).1 == Level::Neutral;
            if d.color != lablink_core::model::Color::Green && !asleep && !d.reasons.is_empty() {
                kit::divider(ui);
                let c = pal(ui).muted;
                for r in &d.reasons {
                    ui.horizontal(|ui| {
                        kit::glyph(ui, Icon::Info, 15.0, c);
                        kit::small(ui, r);
                    });
                }
            }
        });
    }
    action
}
