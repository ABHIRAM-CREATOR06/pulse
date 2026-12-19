//! Pulse by Halonyx theme tokens for egui.
//!
//! Applied by the native desktop UI against the workspace's pinned egui version.

use eframe::egui::{self, Color32, FontId, Stroke, Visuals};

pub const INK: Color32 = Color32::from_rgb(0x08, 0x0B, 0x0C);
pub const INK_RAISED: Color32 = Color32::from_rgb(0x18, 0x21, 0x24);
pub const PAPER: Color32 = Color32::from_rgb(0xF7, 0xF8, 0xF8);
pub const WHITE: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const LIME: Color32 = Color32::from_rgb(0xD8, 0xFF, 0x4F);
pub const SOFT_SIGNAL: Color32 = Color32::from_rgb(0xA7, 0xB0, 0xB2);
pub const MIST: Color32 = Color32::from_rgb(0xD4, 0xDA, 0xDB);
pub const SOFT_INK: Color32 = Color32::from_rgb(0x65, 0x70, 0x73);

/// UI-only hover tint, derived from Ink Raised. Not a brand colour.
pub const INK_HOVER: Color32 = Color32::from_rgb(0x22, 0x31, 0x35);

// Logical points follow the display scale supplied by the operating system.
pub const BASE_SIZE: f32 = 16.0;
pub const fn rem(value: f32) -> f32 {
    BASE_SIZE * value
}
pub const BODY: f32 = rem(1.0);
pub const META: f32 = rem(0.875);
pub const LABEL: f32 = rem(0.75);
pub const PAGE_TITLE: f32 = rem(1.75);
pub const EMPTY_TITLE: f32 = rem(2.0);
pub const EMPTY_BODY: f32 = rem(1.125);
pub const WORDMARK: f32 = rem(1.5);
pub const SPACE_1: f32 = rem(0.25);
pub const SPACE_2: f32 = rem(0.5);
pub const SPACE_3: f32 = rem(0.75);
pub const SPACE_4: f32 = rem(1.0);
pub const SPACE_6: f32 = rem(1.5);
pub const SPACE_8: f32 = rem(2.0);
pub const SPACE_10: f32 = rem(2.5);
pub const TARGET: f32 = rem(2.75);
pub const SIDEBAR: f32 = rem(17.0);
pub const CARD_WIDTH: f32 = rem(40.0);
pub const ICON_SMALL: f32 = rem(1.25);
pub const ICON_LARGE: f32 = rem(4.0);
pub const BODY_LINE: f32 = BODY * 1.5;
pub const META_LINE: f32 = META * 1.45;
pub const EMPTY_LINE: f32 = EMPTY_BODY * 1.6;
pub const TITLE_LINE: f32 = PAGE_TITLE * 1.2;
pub const DEFAULT_INTERFACE_SCALE: f32 = 1.0;

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, egui::FontFamily::Name("Pulse Semibold".into()))
}

/// Use the system semibold face when available, with egui's proportional fallback.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut family = fonts.families[&egui::FontFamily::Proportional].clone();
    #[cfg(target_os = "windows")]
    if let Some(windows_dir) = std::env::var_os("WINDIR") {
        let path = std::path::PathBuf::from(windows_dir)
            .join("Fonts")
            .join("seguisb.ttf");
        if let Ok(bytes) = std::fs::read(path) {
            let name = "pulse-segoe-semibold".to_owned();
            fonts
                .font_data
                .insert(name.clone(), egui::FontData::from_owned(bytes).into());
            family.insert(0, name);
        }
    }
    fonts
        .families
        .insert(egui::FontFamily::Name("Pulse Semibold".into()), family);
    ctx.set_fonts(fonts);
}

/// The interface size hook also scales spacing and hit targets. Native DPI scaling remains active.
pub fn apply_interface_scale(ctx: &egui::Context, scale: f32) {
    ctx.set_zoom_factor(scale);
}

pub fn dark_visuals() -> Visuals {
    let mut v = Visuals::dark();
    v.panel_fill = INK;
    v.window_fill = INK_RAISED;
    v.extreme_bg_color = INK_RAISED; // text inputs
    v.faint_bg_color = INK_RAISED;
    v.code.bg_color = INK_RAISED;
    v.hyperlink_color = LIME;
    v.weak_text_color = Some(MIST);
    v.selection.bg_fill = LIME;
    v.selection.stroke = Stroke::new(1.0, INK);

    v.widgets.noninteractive.bg_fill = INK;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, INK_RAISED);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, WHITE);

    v.widgets.inactive.bg_fill = INK_RAISED;
    v.widgets.inactive.weak_bg_fill = INK_RAISED;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, MIST);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, SOFT_INK);

    v.widgets.hovered.bg_fill = INK_HOVER;
    v.widgets.hovered.weak_bg_fill = INK_HOVER;
    v.widgets.hovered.fg_stroke = Stroke::new(1.5, WHITE);

    v.widgets.active.bg_fill = INK_HOVER;
    v.widgets.active.weak_bg_fill = INK_HOVER;
    v.widgets.active.bg_stroke = Stroke::new(2.0, LIME);
    v.widgets.active.fg_stroke = Stroke::new(1.0, WHITE);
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
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, INK);

    v.widgets.inactive.bg_fill = WHITE;
    v.widgets.inactive.weak_bg_fill = WHITE;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, INK);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, SOFT_INK);

    v.widgets.hovered.fg_stroke = Stroke::new(1.5, INK);

    v.widgets.active.bg_fill = LIME;
    v.widgets.active.weak_bg_fill = LIME;
    v.widgets.active.fg_stroke = Stroke::new(1.5, INK);
    v
}

pub fn apply(ctx: &eframe::egui::Context, dark: bool) {
    ctx.set_visuals_of(egui::Theme::Dark, dark_visuals());
    ctx.set_visuals_of(egui::Theme::Light, light_visuals());
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    ctx.all_styles_mut(|style| {
        style
            .text_styles
            .insert(egui::TextStyle::Body, FontId::proportional(BODY));
        style
            .text_styles
            .insert(egui::TextStyle::Button, semibold(BODY));
        style
            .text_styles
            .insert(egui::TextStyle::Small, FontId::proportional(META));
        style
            .text_styles
            .insert(egui::TextStyle::Heading, semibold(PAGE_TITLE));
        style
            .text_styles
            .insert(egui::TextStyle::Monospace, FontId::monospace(BODY));
        style.spacing.item_spacing = egui::vec2(SPACE_3, SPACE_2);
        style.spacing.button_padding = egui::vec2(SPACE_4, SPACE_2);
        style.spacing.interact_size = egui::vec2(TARGET, TARGET);
        style.spacing.extra_text_line_spacing = SPACE_1;
        style.animation_time = 0.0;
    });
}
