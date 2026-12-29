//! The shared components: every page is built from these, so that buttons,
//! cards, dialogs and states look and behave the same everywhere.
use crate::icons::{self, Icon};
use crate::theme::{self, medium, pal, semibold, CONTROL, CONTROL_SMALL, RADIUS, RADIUS_CONTROL};
use crate::view::{split_details, Level};
use eframe::egui::{
    self, vec2, Align, Color32, CornerRadius, Frame, Layout, Margin, Rect, Response, RichText,
    Role, Sense, Stroke, Ui, Widget, WidgetInfo,
};

// ---- text -----------------------------------------------------------------

pub fn strong(text: impl Into<String>) -> RichText {
    RichText::new(text).font(semibold(14.0))
}
pub fn title(text: impl Into<String>) -> RichText {
    RichText::new(text).font(semibold(16.0))
}
pub fn muted(ui: &mut Ui, text: impl Into<String>) -> Response {
    let c = pal(ui).muted;
    ui.add(egui::Label::new(RichText::new(text).color(c)).wrap())
}
/// A small muted line under or beside something.
pub fn small(ui: &mut Ui, text: impl Into<String>) -> Response {
    let c = pal(ui).muted;
    ui.add(egui::Label::new(RichText::new(text).size(12.5).color(c)).wrap())
}
pub fn body(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.add(egui::Label::new(RichText::new(text)).wrap())
}

// ---- buttons --------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

/// One button. A page has at most one [`primary`] action.
pub struct Btn {
    text: String,
    icon: Option<Icon>,
    look: Look,
    small: bool,
    full: bool,
    selected: bool,
}

pub fn primary(text: impl Into<String>) -> Btn {
    Btn::new(text, Look::Primary)
}
pub fn button(text: impl Into<String>) -> Btn {
    Btn::new(text, Look::Secondary)
}
/// No outline until pointed at: for actions beside a more important one.
pub fn ghost(text: impl Into<String>) -> Btn {
    Btn::new(text, Look::Ghost)
}
pub fn danger(text: impl Into<String>) -> Btn {
    Btn::new(text, Look::Danger)
}

impl Btn {
    fn new(text: impl Into<String>, look: Look) -> Self {
        Btn {
            text: text.into(),
            icon: None,
            look,
            small: false,
            full: false,
            selected: false,
        }
    }
    pub fn icon(mut self, i: Icon) -> Self {
        self.icon = Some(i);
        self
    }
    pub fn small(mut self) -> Self {
        self.small = true;
        self
    }
    /// As wide as the space it is in.
    pub fn full(mut self) -> Self {
        self.full = true;
        self
    }
    pub fn selected(mut self, on: bool) -> Self {
        self.selected = on;
        self
    }
}

/// The outline of the control that has the keyboard focus.
fn focus_ring(ui: &Ui, r: &Response, radius: u8) {
    if r.has_focus() {
        ui.painter().rect_stroke(
            r.rect.expand(2.5),
            CornerRadius::same(radius + 2),
            Stroke::new(1.5, pal(ui).text),
            egui::StrokeKind::Middle,
        );
    }
}

fn pointer(ui: &Ui, r: &Response) {
    if r.hovered() && ui.is_enabled() {
        ui.set_cursor_icon(egui::CursorIcon::PointingHand);
    }
}

impl Widget for Btn {
    fn ui(self, ui: &mut Ui) -> Response {
        let p = pal(ui);
        let (height, pad, icon, font) = if self.small {
            (CONTROL_SMALL, 12.0, 15.0, medium(13.0))
        } else {
            (CONTROL, 16.0, 16.0, medium(14.0))
        };
        let height = if self.full { height + 6.0 } else { height };
        let icon_w = self.icon.map_or(0.0, |_| icon + 8.0);
        let room = if self.full {
            (ui.available_width() - 2.0 * pad - icon_w).max(20.0)
        } else {
            f32::INFINITY
        };
        let galley = egui::WidgetText::from(RichText::new(&self.text)).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            room,
            font,
        );
        let natural = galley.size().x + icon_w;
        let width = if self.full {
            ui.available_width()
        } else {
            natural + 2.0 * pad
        };
        let (rect, r) = ui.allocate_exact_size(vec2(width, height), Sense::click());
        r.widget_info(|| {
            if self.selected {
                WidgetInfo::selected(Role::Button, ui.is_enabled(), true, &self.text)
            } else {
                WidgetInfo::labeled(Role::Button, ui.is_enabled(), &self.text)
            }
        });
        pointer(ui, &r);
        if ui.is_rect_visible(rect) {
            let hot = r.hovered() && ui.is_enabled();
            let (fill, line, text) = match self.look {
                Look::Primary => (
                    if hot {
                        p.text.gamma_multiply(0.88)
                    } else {
                        p.text
                    },
                    Color32::TRANSPARENT,
                    p.on_primary,
                ),
                Look::Secondary => (
                    if hot || self.selected {
                        p.border_strong
                    } else {
                        p.raised
                    },
                    if self.selected {
                        p.muted
                    } else {
                        p.border_strong
                    },
                    p.text,
                ),
                Look::Ghost => (
                    if hot || self.selected {
                        p.raised
                    } else {
                        Color32::TRANSPARENT
                    },
                    Color32::TRANSPARENT,
                    if hot || self.selected {
                        p.text
                    } else {
                        p.muted
                    },
                ),
                Look::Danger => (
                    if hot { p.border_strong } else { p.raised },
                    p.bad.gamma_multiply(0.55),
                    p.bad,
                ),
            };
            let rect = if r.is_pointer_button_down_on() {
                rect.shrink(0.5)
            } else {
                rect
            };
            ui.painter().rect(
                rect,
                RADIUS_CONTROL,
                fill,
                Stroke::new(1.0, line),
                egui::StrokeKind::Inside,
            );
            let mut x = rect.center().x - natural / 2.0;
            if let Some(i) = self.icon {
                let at = Rect::from_center_size(
                    egui::pos2(x + icon / 2.0, rect.center().y),
                    vec2(icon, icon),
                );
                icons::paint(ui.painter(), at, i, text);
                x += icon_w;
            }
            ui.painter().galley(
                egui::pos2(x, rect.center().y - galley.size().y / 2.0),
                galley,
                text,
            );
            focus_ring(ui, &r, RADIUS_CONTROL);
        }
        r
    }
}

/// A square button with an icon only. `label` is its name for people who do
/// not see the icon, and its tooltip.
pub fn icon_button(ui: &mut Ui, icon: Icon, label: &str) -> Response {
    icon_toggle(ui, icon, label, false)
}

pub fn icon_toggle(ui: &mut Ui, icon: Icon, label: &str, on: bool) -> Response {
    let p = pal(ui);
    let (rect, r) = ui.allocate_exact_size(vec2(CONTROL_SMALL, CONTROL_SMALL), Sense::click());
    r.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), label));
    pointer(ui, &r);
    if ui.is_rect_visible(rect) {
        let hot = (r.hovered() && ui.is_enabled()) || on;
        if hot {
            ui.painter().rect_filled(rect, RADIUS_CONTROL, p.raised);
        }
        icons::paint(
            ui.painter(),
            Rect::from_center_size(rect.center(), vec2(17.0, 17.0)),
            icon,
            if hot { p.text } else { p.muted },
        );
        focus_ring(ui, &r, RADIUS_CONTROL);
    }
    r.on_hover_text(label).on_disabled_hover_text(label)
}

/// "More" button with a menu of the less common actions.
pub fn more_menu(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    let r = icon_button(ui, Icon::More, label);
    egui::Popup::menu(&r)
        .align(egui::RectAlign::BOTTOM_END)
        .show(|ui| {
            ui.set_min_width(210.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            add(ui);
        });
}

/// One row of a menu.
pub fn menu_item(ui: &mut Ui, icon: Icon, text: &str, enabled: bool) -> bool {
    item(ui, Some(icon), text, enabled, false)
}
pub fn menu_item_danger(ui: &mut Ui, icon: Icon, text: &str) -> bool {
    item(ui, Some(icon), text, true, true)
}
fn item(ui: &mut Ui, icon: Option<Icon>, text: &str, enabled: bool, danger: bool) -> bool {
    let r = ui
        .add_enabled_ui(enabled, |ui| {
            let p = pal(ui);
            let color = if danger { p.bad } else { p.text };
            let (rect, r) =
                ui.allocate_exact_size(vec2(ui.available_width(), 34.0), Sense::click());
            r.widget_info(|| WidgetInfo::labeled(Role::MenuItem, enabled, text));
            pointer(ui, &r);
            if r.hovered() || r.has_focus() {
                ui.painter().rect_filled(rect, 8, p.raised);
            }
            let mut x = rect.left() + 10.0;
            if let Some(i) = icon {
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(egui::pos2(x + 8.0, rect.center().y), vec2(16.0, 16.0)),
                    i,
                    if danger { p.bad } else { p.muted },
                );
                x += 26.0;
            }
            ui.painter().text(
                egui::pos2(x, rect.center().y),
                egui::Align2::LEFT_CENTER,
                text,
                medium(13.5),
                color,
            );
            r
        })
        .inner;
    if r.clicked() {
        ui.close();
        true
    } else {
        false
    }
}

/// An entry of the sidebar; without its text when `rail`.
pub fn nav_item(ui: &mut Ui, icon: Icon, text: &str, on: bool, rail: bool) -> Response {
    let p = pal(ui);
    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::click());
    r.widget_info(|| WidgetInfo::selected(Role::Button, true, on, text));
    pointer(ui, &r);
    if on || r.hovered() {
        ui.painter().rect_filled(rect, RADIUS_CONTROL, p.raised);
    }
    let color = if on || r.hovered() { p.text } else { p.muted };
    let center = if rail {
        rect.center()
    } else {
        egui::pos2(rect.left() + 21.0, rect.center().y)
    };
    icons::paint(
        ui.painter(),
        Rect::from_center_size(center, vec2(18.0, 18.0)),
        icon,
        color,
    );
    if !rail {
        ui.painter().text(
            egui::pos2(rect.left() + 42.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            text,
            medium(14.0),
            color,
        );
    }
    focus_ring(ui, &r, RADIUS_CONTROL);
    if rail {
        r.on_hover_text(text)
    } else {
        r
    }
}

// ---- pages ----------------------------------------------------------------

/// The scrolling body of a page: centered, never wider than `max`.
pub fn page<R>(ui: &mut Ui, id: &str, max: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::ScrollArea::vertical()
        .id_salt(("page", id))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let room = ui.available_rect_before_wrap();
            let gutter = if room.width() < 640.0 { 18.0 } else { 32.0 };
            let w = (room.width() - 2.0 * gutter).min(max).max(200.0);
            let left = room.left() + ((room.width() - w) / 2.0).max(gutter);
            let rect =
                Rect::from_min_size(egui::pos2(left, room.top() + 28.0), vec2(w, f32::INFINITY));
            let r = ui
                .scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                    ui.set_width(w);
                    add(ui)
                })
                .inner;
            ui.add_space(36.0);
            r
        })
        .inner
}

/// Title and subtitle of a page with its actions on the right (the first one
/// added is the rightmost); below them when the window is narrow.
pub fn header(ui: &mut Ui, text: &str, subtitle: &str, actions: impl FnOnce(&mut Ui)) {
    let words = |ui: &mut Ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        let r = ui.add(egui::Label::new(RichText::new(text).font(semibold(24.0))).wrap());
        r.widget_info(|| WidgetInfo::labeled(Role::Heading, true, text));
        if !subtitle.is_empty() {
            muted(ui, subtitle);
        }
    };
    if ui.available_width() < 620.0 {
        ui.vertical(words);
        ui.add_space(10.0);
        ui.horizontal_wrapped(actions);
    } else {
        ui.horizontal_top(|ui| {
            let w = ui.available_width() * 0.62;
            ui.allocate_ui_with_layout(vec2(w, 0.0), Layout::top_down(Align::Min), words);
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), CONTROL),
                Layout::right_to_left(Align::Center),
                actions,
            );
        });
    }
    ui.add_space(18.0);
}

/// Name of a group of cards.
pub fn section(ui: &mut Ui, text: &str) {
    ui.add_space(14.0);
    let c = pal(ui).muted;
    let r = ui.label(RichText::new(text).font(medium(13.0)).color(c));
    r.widget_info(|| WidgetInfo::labeled(Role::Heading, true, text));
    ui.add_space(2.0);
}

fn card_frame(ui: &Ui) -> Frame {
    let p = pal(ui);
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(RADIUS)
        .inner_margin(Margin::same(20))
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui)
    })
}

/// A card that asks for attention: its outline has the color of `level`.
pub fn alert_card<R>(ui: &mut Ui, level: Level, add: impl FnOnce(&mut Ui) -> R) -> R {
    let c = theme::level_color(ui, level).gamma_multiply(0.5);
    card_frame(ui)
        .stroke(Stroke::new(1.0, c))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// A thin line between the rows of a card.
pub fn divider(ui: &mut Ui) {
    let c = pal(ui).border;
    ui.add_space(4.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter()
        .hline(rect.x_range(), rect.center().y, Stroke::new(1.0, c));
    ui.add_space(4.0);
}

/// An icon on a raised tile, in front of a name.
pub fn tile(ui: &mut Ui, icon: Icon, size: f32) {
    let p = pal(ui);
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    ui.painter().rect_filled(rect, size * 0.28, p.raised);
    icons::paint(
        ui.painter(),
        Rect::from_center_size(rect.center(), vec2(size, size) * 0.48),
        icon,
        p.text,
    );
}

/// An icon the size of the text beside it.
pub fn glyph(ui: &mut Ui, icon: Icon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    icons::paint(ui.painter(), rect, icon, color);
}

/// Name, line below it and something on the right: the head of a card.
pub fn row_head(ui: &mut Ui, icon: Icon, name: &str, below: &str, right: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        tile(ui, icon, 44.0);
        ui.add_space(4.0);
        // The right side first: the name gets what is left.
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            right(ui);
            let h = if below.is_empty() { 20.0 } else { 39.0 };
            let size = vec2(ui.available_width(), h);
            ui.allocate_ui_with_layout(size, Layout::top_down(Align::Min), |ui| {
                ui.set_width(size.x);
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.add(egui::Label::new(title(name)).truncate());
                if !below.is_empty() {
                    let c = pal(ui).muted;
                    ui.add(egui::Label::new(RichText::new(below).size(13.0).color(c)).truncate());
                }
            });
        });
    });
}

/// A setting: what it is on the left, its control on the right.
pub fn setting(ui: &mut Ui, name: &str, about: &str, control: impl FnOnce(&mut Ui)) {
    let words = |ui: &mut Ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.add(egui::Label::new(RichText::new(name).font(medium(14.0))).wrap());
        if !about.is_empty() {
            small(ui, about);
        }
    };
    if ui.available_width() < 460.0 {
        ui.vertical(words);
        ui.horizontal_wrapped(control);
        return;
    }
    ui.horizontal(|ui| {
        let w = ui.available_width() * 0.6;
        // The row centers what it knows the height of.
        let height = |text: &str, font| {
            let g = ui
                .painter()
                .layout(text.to_string(), font, Color32::WHITE, w);
            g.size().y
        };
        let mut h = height(name, medium(14.0));
        if !about.is_empty() {
            h += 3.0 + height(about, egui::FontId::proportional(12.5));
        }
        ui.allocate_ui_with_layout(vec2(w, h), Layout::top_down(Align::Min), words);
        ui.with_layout(Layout::right_to_left(Align::Center), control);
    });
}

/// Name and value, for facts.
pub fn fact(ui: &mut Ui, name: &str, value: impl FnOnce(&mut Ui)) {
    ui.horizontal_top(|ui| {
        let c = pal(ui).muted;
        let w = (ui.available_width() * 0.3).clamp(96.0, 170.0);
        ui.allocate_ui_with_layout(vec2(w, 18.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(w);
            ui.add(egui::Label::new(RichText::new(name).color(c)).wrap());
        });
        ui.vertical(value);
    });
}
pub fn fact_text(ui: &mut Ui, name: &str, value: impl Into<String>) {
    let value = value.into();
    fact(ui, name, |ui| {
        body(ui, value);
    });
}
pub fn fact_mono(ui: &mut Ui, name: &str, value: impl Into<String>) {
    let value = value.into();
    fact(ui, name, |ui| {
        mono(ui, value);
    });
}
pub fn mono(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.add(egui::Label::new(RichText::new(text).monospace()).wrap())
}

/// Text to compare or copy, on its own surface.
pub fn code_block(ui: &mut Ui, text: &str) {
    let p = pal(ui);
    Frame::new()
        .fill(p.bg)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(RADIUS_CONTROL)
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                egui::Label::new(RichText::new(text).monospace())
                    .wrap()
                    .selectable(true),
            );
        });
}

// ---- states ---------------------------------------------------------------

/// The state of something: a dot of its color and a word.
pub fn pill(ui: &mut Ui, level: Level, text: &str) -> Response {
    let color = theme::level_color(ui, level);
    let p = pal(ui);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), medium(12.5), p.text);
    let (rect, r) = ui.allocate_exact_size(vec2(galley.size().x + 32.0, 26.0), Sense::hover());
    r.widget_info(|| WidgetInfo::labeled(Role::Label, true, text));
    ui.painter().rect_filled(rect, 13, p.raised);
    ui.painter()
        .circle_filled(egui::pos2(rect.left() + 13.0, rect.center().y), 3.5, color);
    let text_color = if level == Level::Neutral {
        p.muted
    } else {
        p.text
    };
    ui.painter().galley_with_override_text_color(
        egui::pos2(rect.left() + 22.0, rect.center().y - galley.size().y / 2.0),
        galley,
        text_color,
    );
    r
}

/// A colored dot and a line of text.
pub fn status_line(ui: &mut Ui, level: Level, text: impl Into<String>) {
    let color = theme::level_color(ui, level);
    let text = text.into();
    ui.scope(|ui| {
        // As high as its text, so that it stands on the line of its name.
        ui.spacing_mut().interact_size.y = 18.0;
        ui.horizontal(|ui| {
            dot(ui, color);
            body(ui, text);
        });
    });
}

pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(8.0, 18.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

pub fn busy(ui: &mut Ui, text: impl Into<String>) {
    let text = text.into();
    ui.horizontal(|ui| {
        let c = pal(ui).muted;
        ui.add(egui::Spinner::new().size(15.0).color(c));
        muted(ui, text);
    });
}

fn level_icon(level: Level) -> Icon {
    match level {
        Level::Good => Icon::Check,
        Level::Warn => Icon::Warning,
        Level::Bad => Icon::ShieldAlert,
        Level::Neutral => Icon::Info,
    }
}

/// A message: an icon, plain words, and the technical details on request.
/// Returns true when it was dismissed.
pub fn notice(ui: &mut Ui, level: Level, msg: &str, dismissable: bool) -> bool {
    let mut gone = false;
    let color = theme::level_color(ui, level);
    let p = pal(ui);
    let (head, details) = split_details(msg);
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(
            1.0,
            if level == Level::Neutral {
                p.border
            } else {
                color.gamma_multiply(0.45)
            },
        ))
        .corner_radius(12)
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let icon = if level == Level::Bad {
                    Icon::Warning
                } else {
                    level_icon(level)
                };
                glyph(ui, icon, 18.0, color);
                let w = ui.available_width() - if dismissable { 42.0 } else { 0.0 };
                ui.allocate_ui_with_layout(vec2(w, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(w);
                    body(ui, head);
                    if let Some(d) = details {
                        disclosure(ui, ("details", head), "Technical details", false, |ui| {
                            code_block(ui, d);
                        });
                    }
                });
                if dismissable && icon_button(ui, Icon::Close, "Dismiss").clicked() {
                    gone = true;
                }
            });
        });
    gone
}

/// Nothing here, why, and what to do about it.
pub fn empty(ui: &mut Ui, icon: Icon, name: &str, about: &str, actions: impl FnOnce(&mut Ui)) {
    card(ui, |ui| {
        ui.add_space(30.0);
        ui.vertical_centered(|ui| {
            tile(ui, icon, 56.0);
            ui.add_space(8.0);
            ui.label(RichText::new(name).font(semibold(18.0)));
            ui.scope(|ui| {
                ui.set_max_width(460.0);
                muted(ui, about);
            });
            ui.add_space(10.0);
            centered_row(ui, ("empty", name), actions);
        });
        ui.add_space(30.0);
    });
}

/// A row of controls in the middle: its width is known from the last frame.
pub fn centered_row(
    ui: &mut Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    add: impl FnOnce(&mut Ui),
) {
    let id = ui.scope_id().with(salt);
    let width: Option<f32> = ui.data(|d| d.get_temp(id));
    let full = ui.available_width();
    ui.allocate_ui_with_layout(
        vec2(full, CONTROL),
        Layout::left_to_right(Align::Center),
        |ui| {
            if let Some(w) = width {
                ui.add_space(((full - w) / 2.0).max(0.0));
            } else {
                ui.ctx().request_repaint();
            }
            let r = ui.horizontal(add).response.rect.width();
            if width != Some(r) {
                ui.data_mut(|d| d.insert_temp(id, r));
                ui.ctx().request_repaint();
            }
        },
    );
}

// ---- inputs ---------------------------------------------------------------

/// A named text field.
pub fn field(ui: &mut Ui, name: &str, value: &mut String, hint: &str) -> Response {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        let l = ui.label(RichText::new(name).font(medium(13.0)));
        let w = ui.available_width();
        let r = input(ui, value, hint, w).labelled_by(l.id);
        if ui
            .interact(l.rect, l.id.with("focus"), Sense::click())
            .clicked()
        {
            r.request_focus();
        }
        r
    })
    .inner
}

pub fn input(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .margin(Margin::symmetric(12, 9))
            .desired_width(width),
    )
}

/// An on/off switch. `label` names it for assistive technology.
pub fn switch(ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    let p = pal(ui);
    let (rect, mut r) = ui.allocate_exact_size(vec2(40.0, 24.0), Sense::click());
    if r.clicked() {
        *on = !*on;
        r.mark_changed();
    }
    r.widget_info(|| WidgetInfo::selected(Role::Switch, ui.is_enabled(), *on, label));
    pointer(ui, &r);
    let t = ui.animate_bool_responsive(r.id, *on);
    let (track, knob) = if *on {
        (p.text, p.on_primary)
    } else {
        (p.border_strong, p.muted)
    };
    ui.painter().rect_filled(rect, 12, track);
    ui.painter().circle_filled(
        egui::pos2(
            egui::lerp(rect.left() + 12.0..=rect.right() - 12.0, t),
            rect.center().y,
        ),
        8.0,
        knob,
    );
    focus_ring(ui, &r, 12);
    r
}

/// A switch with its explanation beside it.
pub fn toggle(ui: &mut Ui, on: &mut bool, name: &str, about: &str) -> bool {
    let mut changed = false;
    setting(ui, name, about, |ui| {
        changed = switch(ui, on, name).changed()
    });
    changed
}

/// A tick box for statements the person confirms.
pub fn confirm(ui: &mut Ui, on: &mut bool, text: &str) -> Response {
    ui.scope(|ui| {
        let p = pal(ui);
        let style = ui.style_mut();
        style.wrap_mode = Some(egui::TextWrapMode::Wrap);
        style.spacing.icon_spacing = 10.0;
        // It must be seen: people confirm identities and commands with it.
        for w in [
            &mut style.visuals.widgets.inactive,
            &mut style.visuals.widgets.hovered,
            &mut style.visuals.widgets.active,
        ] {
            w.bg_fill = p.bg;
            w.bg_stroke = Stroke::new(1.5, if *on { p.text } else { p.muted });
            w.fg_stroke = Stroke::new(2.0, p.text);
            w.corner_radius = CornerRadius::same(5);
        }
        ui.checkbox(on, RichText::new(text).color(p.text))
    })
    .inner
}

/// A few choices side by side.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let p = pal(ui);
    let before = *value;
    let right_to_left = ui.layout().prefer_right_to_left();
    Frame::new()
        .fill(p.bg)
        .stroke(Stroke::new(1.0, p.border_strong))
        .corner_radius(RADIUS_CONTROL + 2)
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            // Always in reading order, also where the row is filled from
            // the right.
            let mut add = |(v, name): &(T, &str)| {
                if ui
                    .add(ghost(*name).small().selected(*v == *value))
                    .clicked()
                {
                    *value = *v;
                }
            };
            if right_to_left {
                options.iter().rev().for_each(&mut add);
            } else {
                options.iter().for_each(&mut add);
            }
        });
    before != *value
}

/// A line that opens to more. `open`: whether it starts open.
pub fn disclosure(
    ui: &mut Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    text: &str,
    open: bool,
    add: impl FnOnce(&mut Ui),
) {
    let id = ui.make_persistent_id(("disclosure", salt));
    let mut state =
        egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, open);
    let p = pal(ui);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), medium(13.5), p.muted);
    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::click());
    r.widget_info(|| {
        WidgetInfo::selected(
            Role::DisclosureTriangle,
            ui.is_enabled(),
            state.is_open(),
            text,
        )
    });
    pointer(ui, &r);
    if r.clicked() {
        state.toggle(ui);
    }
    let color = if r.hovered() { p.text } else { p.muted };
    icons::paint(
        ui.painter(),
        Rect::from_center_size(
            egui::pos2(rect.left() + 8.0, rect.center().y),
            vec2(15.0, 15.0),
        ),
        if state.is_open() {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        },
        color,
    );
    ui.painter().galley_with_override_text_color(
        egui::pos2(rect.left() + 24.0, rect.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
    focus_ring(ui, &r, 8);
    state.show_body_unindented(ui, |ui| {
        ui.add_space(4.0);
        ui.set_width(ui.available_width());
        add(ui);
        ui.add_space(4.0);
    });
}

// ---- dialogs --------------------------------------------------------------

/// A dialog over the darkened window. It never grows past the window: what
/// does not fit scrolls.
pub fn modal<R>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> egui::ModalResponse<R> {
    let screen = ctx.content_rect();
    let p = theme::palette(ctx.global_style().visuals.dark_mode);
    egui::Modal::new(egui::Id::unique(id))
        .backdrop_color(Color32::from_black_alpha(170))
        .frame(
            Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0, p.border_strong))
                .corner_radius(RADIUS + 2)
                .inner_margin(Margin::same(24)),
        )
        .show(ctx, |ui| {
            ui.set_width(width.min(screen.width() - 80.0));
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            egui::ScrollArea::vertical()
                .max_height(screen.height() - 110.0)
                // Otherwise it stays as high as the dialog was a frame ago,
                // and what is added at the end is cut.
                .min_scrolled_height(screen.height() - 110.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    add(ui)
                })
                .inner
        })
}

/// Title of a dialog and the line below it.
pub fn modal_title(ui: &mut Ui, text: &str, about: &str) {
    let r = ui.add(egui::Label::new(RichText::new(text).font(semibold(19.0))).wrap());
    r.widget_info(|| WidgetInfo::labeled(Role::Heading, true, text));
    if !about.is_empty() {
        muted(ui, about);
    }
    ui.add_space(8.0);
}

/// The buttons at the end of a dialog: right-aligned, the first one added is
/// the rightmost.
pub fn modal_actions(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.add_space(14.0);
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), CONTROL),
        Layout::right_to_left(Align::Center),
        add,
    );
}

/// A point of a list.
pub fn bullet(ui: &mut Ui, text: impl Into<String>) {
    let text = text.into();
    let c = pal(ui).muted;
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(6.0, 18.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 2.0, c);
        body(ui, text);
    });
}

/// Where the person is in a sequence of steps.
pub fn stepper(ui: &mut Ui, steps: &[&str], current: usize) {
    let p = pal(ui);
    let names = ui.available_width() / steps.len() as f32 >= 96.0;
    let w = ui.available_width() / steps.len() as f32;
    let (rect, r) = ui.allocate_exact_size(
        vec2(ui.available_width(), if names { 34.0 } else { 6.0 }),
        Sense::hover(),
    );
    r.widget_info(|| {
        WidgetInfo::labeled(
            Role::Label,
            true,
            format!(
                "Step {} of {}: {}",
                current + 1,
                steps.len(),
                steps[current]
            ),
        )
    });
    for (i, name) in steps.iter().enumerate() {
        let x = rect.left() + w * i as f32;
        let bar = Rect::from_min_size(egui::pos2(x, rect.top()), vec2(w - 8.0, 3.0));
        ui.painter().rect_filled(
            bar,
            2,
            if i <= current {
                p.text
            } else {
                p.border_strong
            },
        );
        if names {
            ui.painter().text(
                egui::pos2(x, rect.top() + 14.0),
                egui::Align2::LEFT_TOP,
                name,
                medium(12.0),
                if i == current { p.text } else { p.muted },
            );
        }
    }
    ui.add_space(12.0);
}

/// One of several choices, each with its explanation. True when clicked.
pub fn choice(ui: &mut Ui, on: bool, name: &str, about: &str) -> bool {
    let p = pal(ui);
    let r = Frame::new()
        .fill(if on { p.raised } else { Color32::TRANSPARENT })
        .stroke(Stroke::new(1.0, if on { p.muted } else { p.border }))
        .corner_radius(RADIUS_CONTROL)
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(16.0, 18.0), Sense::hover());
                ui.painter().circle_stroke(
                    rect.center(),
                    7.0,
                    Stroke::new(1.5, if on { p.text } else { p.muted }),
                );
                if on {
                    ui.painter().circle_filled(rect.center(), 3.5, p.text);
                }
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.add(egui::Label::new(RichText::new(name).font(medium(14.0))).wrap());
                    if !about.is_empty() {
                        small(ui, about);
                    }
                });
            });
        })
        .response;
    let r = ui.interact(r.rect, ui.scope_id().with(("choice", name)), Sense::click());
    r.widget_info(|| WidgetInfo::selected(Role::RadioButton, ui.is_enabled(), on, name));
    pointer(ui, &r);
    focus_ring(ui, &r, RADIUS_CONTROL);
    r.clicked()
}

/// A card that is one big button; buttons inside it still work.
pub fn card_button(
    ui: &mut Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    label: &str,
    add: impl FnOnce(&mut Ui),
) -> Response {
    let r = ui
        .scope_builder(
            egui::UiBuilder::new()
                .id_salt(("card", egui::Id::unique(salt)))
                .sense(Sense::click()),
            |ui| {
                let p = pal(ui);
                let hot = ui.response().contains_pointer();
                card_frame(ui)
                    .inner_margin(Margin::same(16))
                    .stroke(Stroke::new(
                        1.0,
                        if hot {
                            p.muted.gamma_multiply(0.5)
                        } else {
                            p.border
                        },
                    ))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        add(ui);
                    });
            },
        )
        .response;
    r.widget_info(|| WidgetInfo::labeled(Role::Button, true, label));
    pointer(ui, &r);
    focus_ring(ui, &r, RADIUS);
    r
}

/// What a drop-down is for: by itself it only says what is chosen.
pub fn combo_name<T>(r: egui::InnerResponse<T>, name: &str) {
    r.response
        .widget_info(|| WidgetInfo::labeled(Role::ComboBox, true, name));
}

/// A drop-down with this app's own arrow. Give it a [`combo_name`].
pub fn combo(id: impl std::hash::Hash + std::fmt::Debug) -> egui::ComboBox<'static> {
    egui::ComboBox::from_id_salt(egui::Id::unique(id)).icon(|ui, rect, _, _| {
        icons::paint(
            ui.painter(),
            Rect::from_center_size(rect.center(), vec2(15.0, 15.0)),
            Icon::ChevronDown,
            pal(ui).muted,
        );
    })
}
