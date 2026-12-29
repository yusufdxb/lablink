//! What the macOS menu bar and window ask of the app.
use super::*;
use crate::macos::{self, Command};
use std::time::Duration;

/// Leaving full screen is animated; hiding in the middle of it does nothing.
const AFTER_FULL_SCREEN: Duration = Duration::from_millis(900);

#[derive(Default)]
pub(super) struct MacWindow {
    /// Menu commands waiting for the next frame.
    pending: Vec<Command>,
    quitting: bool,
    /// Modifiers to put back after a Select All from the menu.
    restore: Option<egui::Modifiers>,
    /// Hide once the window has left full screen.
    hide_after: Option<Instant>,
}

impl MacWindow {
    pub(super) fn install(ctx: &egui::Context) -> Self {
        // Settings is in the application menu, the other pages in View.
        let pages: Vec<&str> = shell::NAV
            .iter()
            .filter(|(tab, ..)| *tab != Tab::Settings)
            .map(|(_, _, name)| *name)
            .collect();
        macos::install(ctx, &pages);
        Self::default()
    }
}

impl App {
    /// Edit commands become the input egui expects; the rest wait for
    /// [`App::mac_window`].
    pub(super) fn mac_menu_input(&mut self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        if let Some(m) = self.mac.restore.take() {
            raw.events.push(egui::Event::ModifiersChanged(m));
        }
        for command in macos::take() {
            match command {
                Command::Cut => raw.events.push(egui::Event::Cut),
                Command::Copy => raw.events.push(egui::Event::Copy),
                Command::Paste => {
                    if let Some(text) = macos::clipboard_text() {
                        raw.events
                            .push(egui::Event::Paste(text.replace("\r\n", "\n")));
                    }
                }
                Command::SelectAll => {
                    // The page reads the held modifiers, not only the key's.
                    let held = ctx.input(|i| i.modifiers);
                    let command = egui::Modifiers {
                        command: true,
                        mac_cmd: true,
                        ..held
                    };
                    self.mac.restore = Some(held);
                    raw.events.push(egui::Event::ModifiersChanged(command));
                    raw.events.push(egui::Event::Key {
                        key: egui::Key::A,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: command,
                    });
                    ctx.request_repaint();
                }
                other => self.mac.pending.push(other),
            }
        }
    }

    /// What a widget copied goes to the system clipboard.
    pub(super) fn mac_copy_out(&self, ctx: &egui::Context) {
        ctx.output(|o| {
            for command in &o.commands {
                if let egui::OutputCommand::CopyText(text) = command {
                    macos::set_clipboard_text(text);
                }
            }
        });
    }

    pub(super) fn mac_window(&mut self, ctx: &egui::Context) {
        for command in std::mem::take(&mut self.mac.pending) {
            match command {
                Command::Quit => {
                    self.mac.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Command::ZoomIn => egui::gui_zoom::zoom_in(ctx),
                Command::ZoomOut => egui::gui_zoom::zoom_out(ctx),
                Command::ZoomReset => ctx.set_zoom_factor(1.0),
                Command::Help => ctx.open_url(egui::OpenUrl::new_tab(concat!(
                    env!("CARGO_PKG_HOMEPAGE"),
                    "/blob/main/docs/GUI.md"
                ))),
                Command::Settings if !self.dialog_open() => self.go(Tab::Settings),
                Command::Refresh if !self.dialog_open() => self.refresh(),
                Command::Page(i) if !self.dialog_open() => {
                    if let Some((tab, ..)) = shell::NAV.get(i) {
                        if *tab != Tab::Ros || self.ros_enabled() {
                            self.go(*tab);
                        }
                    }
                }
                _ => {}
            }
        }
        // Closing the window puts the app away; only Quit ends it.
        let (close, full) = ctx.input(|i| {
            let v = i.viewport();
            (v.close_requested(), v.fullscreen == Some(true))
        });
        if close && !self.mac.quitting {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if full {
                ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
                self.mac.hide_after = Some(Instant::now() + AFTER_FULL_SCREEN);
            } else {
                macos::hide();
            }
        }
        if let Some(at) = self.mac.hide_after {
            match at.checked_duration_since(Instant::now()) {
                Some(left) => ctx.request_repaint_after(left),
                None => {
                    self.mac.hide_after = None;
                    macos::hide();
                }
            }
        }
    }
}
