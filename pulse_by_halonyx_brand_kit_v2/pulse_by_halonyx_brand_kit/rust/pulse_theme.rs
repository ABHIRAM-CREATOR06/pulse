//! Pulse by Halonyx theme tokens for egui.
//!
//! Applied by the native desktop UI against the workspace's pinned egui version.

use eframe::egui::{Color32, Stroke, Visuals};

pub const INK: Color32 = Color32::from_rgb(0x08, 0x0B, 0x0C);
pub const INK_RAISED: Color32 = Color32::from_rgb(0x18, 0x21, 0x24);
pub const PAPER: Color32 = Color32::from_rgb(0xF7, 0xF8, 0xF8);
pub const WHITE: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const LIME: Color32 = Color32::from_rgb(0xD8, 0xFF, 0x4F);
pub const SOFT_SIGNAL: Color32 = Color32::from_rgb(0xA7, 0xB0, 0xB2);
pub const MIST: Color32 = Color32::from_rgb(0xD4, 0xDA, 0xDB);
pub const SOFT_INK: Color32 = Color32::from_rgb(0x65, 0x70, 0x73);

/// UI-only hover tint, derived from Ink Raised. Not a brand colour.
const INK_HOVER: Color32 = Color32::from_rgb(0x22, 0x31, 0x35);

pub fn dark_visuals() -> Visuals {
    let mut v = Visuals::dark();
    v.panel_fill = INK;
    v.window_fill = INK_RAISED;
    v.extreme_bg_color = INK_RAISED; // text inputs
    v.faint_bg_color = INK_RAISED;
    v.code.bg_color = INK_RAISED;
    v.hyperlink_color = LIME;
    v.weak_text_color = Some(SOFT_SIGNAL);
    v.selection.bg_fill = LIME;
    v.selection.stroke = Stroke::new(1.0, INK);

    v.widgets.noninteractive.bg_fill = INK;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, INK_RAISED);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, MIST);

    v.widgets.inactive.bg_fill = INK_RAISED;
    v.widgets.inactive.weak_bg_fill = INK_RAISED;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, MIST);

    v.widgets.hovered.bg_fill = INK_HOVER;
    v.widgets.hovered.weak_bg_fill = INK_HOVER;
    v.widgets.hovered.fg_stroke = Stroke::new(1.5, WHITE);

    v.widgets.active.bg_fill = LIME;
    v.widgets.active.weak_bg_fill = LIME;
    v.widgets.active.fg_stroke = Stroke::new(1.5, INK);
    v
}

pub fn light_visuals() -> Visuals {
    let mut v = Visuals::light();
    v.panel_fill = PAPER;
    v.window_fill = WHITE;
    v.extreme_bg_color = WHITE;
    v.faint_bg_color = PAPER;
    v.hyperlink_color = INK; // lime fails contrast on light surfaces
    v.weak_text_color = Some(SOFT_INK);
    v.selection.bg_fill = LIME;
    v.selection.stroke = Stroke::new(1.0, INK);

    v.widgets.noninteractive.bg_fill = PAPER;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, MIST);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, SOFT_INK);

    v.widgets.inactive.bg_fill = WHITE;
    v.widgets.inactive.weak_bg_fill = WHITE;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, INK);

    v.widgets.hovered.fg_stroke = Stroke::new(1.5, INK);

    v.widgets.active.bg_fill = LIME;
    v.widgets.active.weak_bg_fill = LIME;
    v.widgets.active.fg_stroke = Stroke::new(1.5, INK);
    v
}

pub fn apply(ctx: &eframe::egui::Context, dark: bool) {
    ctx.set_visuals(if dark {
        dark_visuals()
    } else {
        light_visuals()
    });
}
