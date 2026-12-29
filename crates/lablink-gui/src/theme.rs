//! The one place that decides how LabLink looks: colors, type and spacing.
//! Pages take colors from [`Palette`] and widgets from `kit`; no page picks
//! its own.
use eframe::egui::{
    self, epaint::text::VariationCoords, Color32, CornerRadius, FontData, FontDefinitions,
    FontFamily, FontId, FontTweak, Stroke, TextStyle,
};
use std::sync::Arc;

/// Every color of one appearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// Window background.
    pub bg: Color32,
    /// Cards, dialogs and the sidebar.
    pub panel: Color32,
    /// Controls and icon tiles on a panel.
    pub raised: Color32,
    /// Dividers and card outlines.
    pub border: Color32,
    /// Outlines of controls, and controls under the pointer.
    pub border_strong: Color32,
    /// Primary text and the fill of the primary button.
    pub text: Color32,
    /// Text on the primary button.
    pub on_primary: Color32,
    pub muted: Color32,
    /// Healthy and connected, nothing else.
    pub good: Color32,
    /// Warnings only.
    pub warn: Color32,
    /// Errors and security stops only.
    pub bad: Color32,
}

/// The approved palette.
pub const DARK: Palette = Palette {
    bg: Color32::from_rgb(0x09, 0x09, 0x0B),
    panel: Color32::from_rgb(0x14, 0x14, 0x17),
    raised: Color32::from_rgb(0x20, 0x20, 0x24),
    border: Color32::from_rgb(0x27, 0x27, 0x2A),
    border_strong: Color32::from_rgb(0x30, 0x30, 0x34),
    text: Color32::from_rgb(0xFA, 0xFA, 0xFA),
    on_primary: Color32::from_rgb(0x09, 0x09, 0x0B),
    muted: Color32::from_rgb(0xA1, 0xA1, 0xAA),
    good: Color32::from_rgb(0x4A, 0xDE, 0x80),
    warn: Color32::from_rgb(0xE5, 0xB4, 0x54),
    bad: Color32::from_rgb(0xF0, 0x7C, 0x7C),
};

/// The same system for people who chose the light appearance: neutral, with
/// the state colors darkened until they are readable on white.
pub const LIGHT: Palette = Palette {
    bg: Color32::from_rgb(0xFA, 0xFA, 0xFA),
    panel: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    raised: Color32::from_rgb(0xF1, 0xF1, 0xF3),
    border: Color32::from_rgb(0xE4, 0xE4, 0xE7),
    border_strong: Color32::from_rgb(0xD4, 0xD4, 0xD8),
    text: Color32::from_rgb(0x09, 0x09, 0x0B),
    on_primary: Color32::from_rgb(0xFA, 0xFA, 0xFA),
    muted: Color32::from_rgb(0x52, 0x52, 0x5B),
    good: Color32::from_rgb(0x15, 0x73, 0x3A),
    warn: Color32::from_rgb(0x8A, 0x5A, 0x00),
    bad: Color32::from_rgb(0xB4, 0x23, 0x23),
};

pub fn palette(dark: bool) -> &'static Palette {
    if dark {
        &DARK
    } else {
        &LIGHT
    }
}

/// The palette in effect here.
pub fn pal(ui: &egui::Ui) -> &'static Palette {
    palette(ui.visuals().dark_mode)
}

/// Radius of cards and dialogs, and of controls.
pub const RADIUS: u8 = 14;
pub const RADIUS_CONTROL: u8 = 10;
/// Height of ordinary and of small controls.
pub const CONTROL: f32 = 38.0;
pub const CONTROL_SMALL: f32 = 32.0;

/// Inter in one weight; `Regular` is the default family.
pub fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("medium".into()))
}
pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

/// Inter (SIL OFL 1.1, packaging/fonts), one variable file for all weights.
const INTER: &[u8] = include_bytes!("../../../packaging/fonts/Inter.ttf");

fn fonts() -> FontDefinitions {
    let mut f = FontDefinitions::default();
    let fallback = f
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    for (name, weight, family) in [
        ("inter", 400.0, FontFamily::Proportional),
        ("inter-medium", 500.0, FontFamily::Name("medium".into())),
        ("inter-semibold", 600.0, FontFamily::Name("semibold".into())),
    ] {
        let data = FontData::from_static(INTER).tweak(FontTweak {
            coords: VariationCoords::new([(b"wght", weight)]),
            ..Default::default()
        });
        f.font_data.insert(name.into(), Arc::new(data));
        let mut list = vec![name.to_string()];
        list.extend(fallback.iter().cloned());
        f.families.insert(family, list);
    }
    f
}

pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    ctx.all_styles_mut(|style| {
        let p = *palette(style.visuals.dark_mode);
        style.interaction.selectable_labels = false;
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 7.0);
        style.spacing.interact_size.y = 34.0;
        style.spacing.combo_height = 320.0;
        style.spacing.icon_width = 18.0;
        style.spacing.menu_margin = egui::Margin::same(6);
        style.spacing.window_margin = egui::Margin::same(24);
        for (which, font) in [
            (TextStyle::Body, FontId::proportional(14.0)),
            (TextStyle::Button, medium(14.0)),
            (TextStyle::Small, FontId::proportional(12.5)),
            (TextStyle::Heading, semibold(24.0)),
            (TextStyle::Monospace, FontId::monospace(12.5)),
        ] {
            style.text_styles.insert(which, font);
        }
        let v = &mut style.visuals;
        v.panel_fill = p.bg;
        v.window_fill = p.panel;
        v.extreme_bg_color = p.bg;
        v.faint_bg_color = p.panel;
        v.text_edit_bg_color = Some(p.bg);
        v.code_bg_color = p.bg;
        v.weak_text_color = Some(p.muted);
        v.warn_fg_color = p.warn;
        v.error_fg_color = p.bad;
        v.hyperlink_color = p.text;
        v.selection.bg_fill = p.border_strong;
        v.selection.stroke = Stroke::new(1.5, p.text);
        v.window_stroke = Stroke::new(1.0, p.border_strong);
        v.window_corner_radius = CornerRadius::same(RADIUS);
        v.menu_corner_radius = CornerRadius::same(12);
        v.window_shadow = egui::epaint::Shadow::NONE;
        v.popup_shadow = egui::epaint::Shadow::NONE;
        v.disabled_alpha = 0.45;
        let widgets = &mut v.widgets;
        for (w, fill, line) in [
            (&mut widgets.noninteractive, p.panel, p.border),
            (&mut widgets.inactive, p.raised, p.border_strong),
            (&mut widgets.hovered, p.border_strong, p.border_strong),
            (&mut widgets.active, p.border, p.text),
            (&mut widgets.open, p.raised, p.muted),
        ] {
            w.bg_fill = fill;
            w.weak_bg_fill = fill;
            w.bg_stroke = Stroke::new(1.0, line);
            w.fg_stroke = Stroke::new(1.0, p.text);
            w.corner_radius = CornerRadius::same(RADIUS_CONTROL);
            w.expansion = 0.0;
        }
    });
    ctx.set_theme(egui::ThemePreference::Dark);
}

pub fn apply(ctx: &egui::Context, name: &str) {
    ctx.set_theme(match name {
        "Light" => egui::ThemePreference::Light,
        "System Default" => egui::ThemePreference::System,
        _ => egui::ThemePreference::Dark,
    });
    // On Linux winit reports no system theme (X11 never, Wayland only what
    // the app set), so egui's System Default would always fall back to dark
    // while the window frame follows the desktop. Use the desktop's own
    // preference as the fallback instead (System Default only).
    // macOS reports its appearance and every change of it.
    if name == "System Default" && !cfg!(target_os = "macos") {
        if let Some(t) = desktop_theme(ctx, query_desktop_theme) {
            if ctx.options(|o| o.fallback_theme) != t {
                ctx.options_mut(|o| o.fallback_theme = t);
            }
        }
    }
}

/// When the desktop's light/dark preference is asked for: once at startup
/// (the first frame with System Default) and again each time the window
/// regains focus, which is when the user may have changed it. Never on a
/// timer, and at most one query at a time. A failed query (no dbus-send, no
/// portal) leaves the answer unknown and the dark fallback in place.
#[derive(Clone)]
struct DesktopThemeWatch {
    /// 0 unknown, 1 dark, 2 light; written by the query thread.
    answer: std::sync::Arc<std::sync::atomic::AtomicU8>,
    in_flight: std::sync::Arc<std::sync::atomic::AtomicBool>,
    started: bool,
    /// The window has been focused at least once (the startup query covers
    /// the first focus).
    seen_focus: bool,
    was_focused: bool,
}

/// What a frame should do: `true` starts a query.
fn wants_query(w: &mut DesktopThemeWatch, focused: bool) -> bool {
    let mut query = false;
    if !w.started {
        w.started = true;
        query = true;
    } else if focused && !w.was_focused && w.seen_focus {
        query = true;
    }
    if focused {
        w.seen_focus = true;
    }
    w.was_focused = focused;
    query
}

fn desktop_theme(ctx: &egui::Context, query: fn() -> Option<egui::Theme>) -> Option<egui::Theme> {
    use std::sync::atomic::Ordering;
    let id = egui::Id::unique("lablink-desktop-theme-watch");
    let focused = ctx.input(|i| i.focused);
    let (watch, start) = ctx.data_mut(|d| {
        let w = d.get_temp_mut_or_insert_with(id, || DesktopThemeWatch {
            answer: Default::default(),
            in_flight: Default::default(),
            started: false,
            seen_focus: false,
            was_focused: false,
        });
        let start = wants_query(w, focused);
        (w.clone(), start)
    });
    if start && !watch.in_flight.swap(true, Ordering::AcqRel) {
        let (answer, in_flight, ctx2) =
            (watch.answer.clone(), watch.in_flight.clone(), ctx.clone());
        let spawned = std::thread::Builder::new()
            .name("desktop-theme".into())
            .spawn(move || {
                if let Some(t) = query() {
                    let v = if t == egui::Theme::Dark { 1 } else { 2 };
                    if answer.swap(v, Ordering::AcqRel) != v {
                        ctx2.request_repaint();
                    }
                }
                in_flight.store(false, Ordering::Release);
            });
        if spawned.is_err() {
            watch.in_flight.store(false, Ordering::Release);
        }
    }
    match watch.answer.load(Ordering::Acquire) {
        1 => Some(egui::Theme::Dark),
        2 => Some(egui::Theme::Light),
        _ => None,
    }
}

/// Ask the XDG desktop portal for `org.freedesktop.appearance color-scheme`,
/// the setting GNOME, KDE and the window decorations use.
fn query_desktop_theme() -> Option<egui::Theme> {
    let out = std::process::Command::new("dbus-send")
        .args([
            "--reply-timeout=500",
            "--print-reply=literal",
            "--dest=org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Settings.Read",
            "string:org.freedesktop.appearance",
            "string:color-scheme",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_color_scheme(&String::from_utf8_lossy(&out.stdout))
}

/// `variant  variant  uint32 N`: 1 prefers dark; 0 (no preference) and 2
/// prefer light, as GTK and libadwaita read it.
fn parse_color_scheme(reply: &str) -> Option<egui::Theme> {
    match reply.split_whitespace().last()? {
        "1" => Some(egui::Theme::Dark),
        "0" | "2" => Some(egui::Theme::Light),
        _ => None,
    }
}

pub fn level_color(ui: &egui::Ui, level: crate::view::Level) -> Color32 {
    let p = pal(ui);
    match level {
        crate::view::Level::Good => p.good,
        crate::view::Level::Warn => p.warn,
        crate::view::Level::Bad => p.bad,
        crate::view::Level::Neutral => p.muted,
    }
}

#[cfg(test)]
mod palette_tests {
    use super::*;

    fn hex(c: Color32) -> String {
        format!("#{:02X}{:02X}{:02X}", c.r(), c.g(), c.b())
    }

    /// The approved colors. A change here is a design decision.
    #[test]
    fn the_dark_palette_is_the_approved_one() {
        let p = DARK;
        assert_eq!(
            [
                p.bg,
                p.panel,
                p.raised,
                p.border,
                p.border_strong,
                p.text,
                p.muted,
                p.good
            ]
            .map(hex),
            [
                "#09090B", "#141417", "#202024", "#27272A", "#303034", "#FAFAFA", "#A1A1AA",
                "#4ADE80"
            ]
        );
    }

    /// WCAG contrast ratio.
    fn contrast(a: Color32, b: Color32) -> f32 {
        let lum = |c: Color32| {
            let f = |v: u8| {
                let v = v as f32 / 255.0;
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
        };
        let (a, b) = (lum(a), lum(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn all_text_is_readable_in_both_appearances() {
        for p in [DARK, LIGHT] {
            for bg in [p.bg, p.panel, p.raised] {
                for fg in [p.text, p.muted, p.good, p.warn, p.bad] {
                    let c = contrast(fg, bg);
                    assert!(c >= 4.5, "{} on {}: {c:.2}", hex(fg), hex(bg));
                }
            }
            assert!(contrast(p.on_primary, p.text) >= 7.0);
        }
    }

    /// Neither appearance has a blue or purple accent: apart from the state
    /// colors everything is a neutral grey.
    #[test]
    fn only_states_have_a_hue() {
        for p in [DARK, LIGHT] {
            for c in [
                p.bg,
                p.panel,
                p.raised,
                p.border,
                p.border_strong,
                p.text,
                p.on_primary,
                p.muted,
            ] {
                let (lo, hi) = (c.r().min(c.g()).min(c.b()), c.r().max(c.g()).max(c.b()));
                assert!(hi - lo <= 9, "{} is not neutral", hex(c));
            }
        }
    }
}

#[cfg(test)]
mod window_theme_tests {
    use super::*;

    /// The window frame (Wayland client-side decorations) follows the app's
    /// appearance: egui sends the window theme when it changes
    /// (`Options::sync_window_theme`, on by default). True Black is a dark
    /// frame, Light a light one, System Default lets the desktop decide.
    #[test]
    fn window_frame_follows_the_appearance() {
        let ctx = egui::Context::default();
        let sent = |name: &str| {
            let mut out = ctx.run_ui(Default::default(), |ui| apply(ui.ctx(), name));
            out.textures_delta.clear();
            out.viewport_output
                .values()
                .flat_map(|v| v.commands.iter())
                .filter_map(|c| match c {
                    egui::ViewportCommand::SetTheme(t) => Some(*t),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(sent("Light"), [egui::SystemTheme::Light]);
        assert_eq!(sent("Light"), [], "an unchanged appearance is not resent");
        assert_eq!(sent("True Black"), [egui::SystemTheme::Dark]);
        assert_eq!(sent("System Default"), [egui::SystemTheme::SystemDefault]);
    }

    static QUERIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    fn counting_query() -> Option<egui::Theme> {
        QUERIES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(egui::Theme::Light)
    }

    /// Run one frame with the given focus; wait until no query is running.
    fn frame(ctx: &egui::Context, focused: bool) -> Option<egui::Theme> {
        let input = egui::RawInput {
            focused,
            ..Default::default()
        };
        let mut seen = None;
        let mut out = ctx.run_ui(input, |ui| seen = desktop_theme(ui.ctx(), counting_query));
        out.textures_delta.clear();
        let id = egui::Id::unique("lablink-desktop-theme-watch");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while ctx
            .data(|d| d.get_temp::<DesktopThemeWatch>(id))
            .is_some_and(|w| w.in_flight.load(std::sync::atomic::Ordering::Acquire))
        {
            assert!(std::time::Instant::now() < deadline, "query never finished");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        seen
    }

    /// Startup asks once; an unfocused, idle window never asks again, however
    /// many frames run; regaining focus asks once more.
    #[test]
    fn desktop_theme_is_queried_at_startup_and_on_refocus_only() {
        use std::sync::atomic::Ordering::SeqCst;
        let ctx = egui::Context::default();
        let n = || QUERIES.load(SeqCst);
        frame(&ctx, false); // first frame: startup query
        assert_eq!(n(), 1);
        assert_eq!(frame(&ctx, false), Some(egui::Theme::Light));
        frame(&ctx, true); // first focus: covered by the startup query
        assert_eq!(n(), 1);
        for _ in 0..50 {
            frame(&ctx, true); // focused, no change of focus
        }
        assert_eq!(n(), 1, "staying focused does not query");
        for _ in 0..200 {
            frame(&ctx, false); // lost focus, then unfocused and idle
        }
        assert_eq!(n(), 1, "no query may run while the window is unfocused");
        frame(&ctx, true); // regained focus
        assert_eq!(n(), 2);
    }

    #[test]
    fn focus_transitions_decide_queries() {
        let mut w = DesktopThemeWatch {
            answer: Default::default(),
            in_flight: Default::default(),
            started: false,
            seen_focus: false,
            was_focused: false,
        };
        assert!(wants_query(&mut w, true), "startup");
        assert!(!wants_query(&mut w, true));
        assert!(!wants_query(&mut w, false));
        assert!(!wants_query(&mut w, false));
        assert!(wants_query(&mut w, true), "regained focus");
    }

    #[test]
    fn desktop_color_scheme_is_parsed_like_gtk() {
        assert_eq!(
            parse_color_scheme("   variant       variant          uint32 1\n"),
            Some(egui::Theme::Dark)
        );
        assert_eq!(
            parse_color_scheme("variant variant uint32 0"),
            Some(egui::Theme::Light)
        );
        assert_eq!(
            parse_color_scheme("variant variant uint32 2"),
            Some(egui::Theme::Light)
        );
        assert_eq!(parse_color_scheme(""), None);
        assert_eq!(parse_color_scheme("Error org.freedesktop.DBus"), None);
    }
}
