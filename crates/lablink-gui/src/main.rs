//! lablink-gui: native desktop client for the `lablinkd` daemon.
//!
//! A thin client: every fact on screen comes from the daemon over its Unix
//! socket. There is no network discovery or probing code in this crate.

mod app;
mod files;
mod flow;
mod health;
mod icons;
mod kit;
#[cfg(target_os = "macos")]
mod macos;
mod onboarding;
mod ros;
mod scan;
mod settings;
mod term;
mod terminal_app;
mod theme;
mod view;
mod wizard;
mod worker;

use eframe::egui;

/// The logo every LabLink surface uses, built from packaging/app-icon.png
/// by scripts/build-icons.sh.
pub const LOGO_PNG: &[u8] = include_bytes!("../../../packaging/icons/lablink-256.png");

/// "LabLink 0.4.0" plus the commit when the build recorded one.
pub fn version_line() -> String {
    format!(
        "LabLink {}{}",
        lablink_core::VERSION,
        lablink_core::GIT_SHA
            .map(|s| format!(" (commit {s})"))
            .unwrap_or_default()
    )
}

/// True when some graphical session is reachable: X11 or Wayland on Linux.
/// macOS has neither variable; its window server is asked by opening.
fn have_display() -> bool {
    cfg!(target_os = "macos")
        || ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
            .iter()
            .any(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()))
}

const NO_DISPLAY: &str = "no graphical session found (DISPLAY and WAYLAND_DISPLAY are not set), so the desktop app cannot open here. Over SSH or on a server use the command line: `lablink status`, `lablink --help`.";

fn main() {
    // Answer informational flags without opening a window, so scripts and
    // installers can check the binary on headless machines.
    if let Some(a) = std::env::args().nth(1) {
        match a.as_str() {
            "--version" | "-V" => {
                println!(
                    "lablink-gui {}",
                    version_line().trim_start_matches("LabLink ")
                );
                return;
            }
            "--help" | "-h" => {
                println!("{}\n\nUsage: lablink-gui\n\nOpens the LabLink desktop app. It needs a graphical session and talks to lablinkd; use `lablink` for the command line.", version_line());
                return;
            }
            other => {
                eprintln!("lablink-gui: unknown argument '{other}' (try --help)");
                std::process::exit(2);
            }
        }
    }
    if !have_display() {
        eprintln!("lablink-gui: {NO_DISPLAY}");
        std::process::exit(2);
    }
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("LabLink")
        .with_app_id("lablink-gui")
        .with_inner_size([1160.0, 820.0])
        .with_min_inner_size([560.0, 440.0]);
    // In an app bundle macOS shows the bundle's own icon (empty icon data
    // leaves it alone).
    let bundled = cfg!(target_os = "macos")
        && std::env::current_exe()
            .is_ok_and(|p| p.to_string_lossy().contains(".app/Contents/MacOS/"));
    match eframe::icon_data::from_png_bytes(LOGO_PNG) {
        _ if bundled => viewport = viewport.with_icon(egui::IconData::default()),
        Ok(icon) => viewport = viewport.with_icon(icon),
        Err(e) => eprintln!("lablink-gui: window icon not loaded: {e}"),
    }
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    // The app installs its own menu bar.
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::EventLoopBuilderExtMacOS;
        options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_default_menu(false);
        }));
    }
    if let Err(e) = eframe::run_native(
        "LabLink",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    ) {
        eprintln!("lablink-gui: could not open the desktop app: {e}");
        std::process::exit(1);
    }
}
