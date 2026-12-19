use eframe::egui::{self, Align, Color32, FontId, Pos2, Rect, Response, Stroke, StrokeKind, Ui};

use crate::pulse_theme as theme;

#[derive(Clone, Copy)]
pub enum Icon {
    Chats,
    Contacts,
    Account,
    Protection,
    Lookup,
    Settings,
    Shield,
}

#[derive(Clone, Copy)]
pub enum Action {
    Primary,
    Secondary,
    Ghost,
}

pub fn text_color(ui: &Ui, secondary: bool) -> Color32 {
    match (ui.visuals().dark_mode, secondary) {
        (true, false) => theme::WHITE,
        (true, true) => theme::MIST,
        (false, false) => theme::INK,
        (false, true) => theme::SOFT_INK,
    }
}

pub fn text(
    ui: &mut Ui,
    value: &str,
    font: FontId,
    color: Color32,
    line_height: f32,
    centered: bool,
) {
    let mut job = egui::text::LayoutJob::simple_format(
        value.to_owned(),
        egui::text::TextFormat {
            font_id: font,
            color,
            line_height: Some(line_height),
            ..Default::default()
        },
    );
    job.wrap.max_width = ui.available_width();
    if centered {
        job.halign = Align::Center;
    }
    ui.add(egui::Label::new(job));
}

pub fn section_label(ui: &mut Ui, label: &str) {
    ui.add_space(theme::SPACE_6);
    let mut job = egui::text::LayoutJob::simple_format(
        label.to_owned(),
        egui::text::TextFormat {
            font_id: theme::semibold(theme::LABEL),
            color: if ui.visuals().dark_mode {
                theme::SOFT_SIGNAL
            } else {
                theme::SOFT_INK
            },
            extra_letter_spacing: theme::LABEL * 0.08,
            ..Default::default()
        },
    );
    job.wrap.max_width = ui.available_width();
    ui.add(egui::Label::new(job));
    ui.add_space(theme::SPACE_2);
}

pub fn focus_ring(ui: &Ui, response: &Response) {
    if response.has_focus() {
        let rect = response.rect.expand(theme::SPACE_2 * 0.25);
        if !ui.visuals().dark_mode {
            ui.painter().rect_stroke(
                rect.expand(2.0),
                egui::CornerRadius::same(12),
                Stroke::new(1.0, theme::INK),
                StrokeKind::Outside,
            );
        }
        ui.painter().rect_stroke(
            rect,
            egui::CornerRadius::same(10),
            Stroke::new(2.0, theme::LIME),
            StrokeKind::Outside,
        );
    }
}

pub fn nav_item(ui: &mut Ui, label: &str, icon: Icon, selected: bool) -> Response {
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), theme::TARGET),
        egui::Sense::click(),
    );
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, label));
    if selected {
        ui.ctx().accesskit_node_builder(response.id, |node| {
            node.set_aria_current(egui::accesskit::AriaCurrent::Page);
        });
    }
    let dark = ui.visuals().dark_mode;
    let fill = if selected {
        theme::LIME
    } else if response.hovered() || response.is_pointer_button_down_on() {
        if dark { theme::INK_HOVER } else { theme::PAPER }
    } else {
        Color32::TRANSPARENT
    };
    let color = if selected {
        theme::INK
    } else {
        text_color(ui, false)
    };
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::same(8), fill);
    let icon_rect = Rect::from_center_size(
        egui::pos2(rect.left() + theme::SPACE_3 + 10.0, rect.center().y),
        egui::Vec2::splat(theme::ICON_SMALL),
    );
    draw_icon(ui.painter(), icon_rect, icon, color);
    ui.painter().text(
        egui::pos2(icon_rect.right() + theme::SPACE_3, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        theme::semibold(theme::BODY),
        color,
    );
    focus_ring(ui, &response);
    response
}

pub fn action_row(ui: &mut Ui, actions: &[(&str, Action)]) -> Option<usize> {
    let gap = theme::SPACE_3;
    let widths: Vec<f32> = actions
        .iter()
        .map(|(label, _)| {
            ui.ctx().fonts_mut(|fonts| {
                fonts
                    .layout_no_wrap(
                        (*label).to_owned(),
                        theme::semibold(theme::BODY),
                        Color32::WHITE,
                    )
                    .size()
                    .x
            }) + theme::SPACE_4 * 2.0
        })
        .collect();
    let mut result = None;
    let mut start = 0;
    while start < actions.len() {
        let mut end = start + 1;
        let mut width = widths[start];
        while end < actions.len() && width + gap + widths[end] <= ui.available_width() {
            width += gap + widths[end];
            end += 1;
        }
        ui.horizontal(|ui| {
            ui.add_space(((ui.available_width() - width) * 0.5).max(0.0));
            ui.spacing_mut().item_spacing.x = gap;
            for index in start..end {
                if action_button(ui, actions[index].0, actions[index].1).clicked() {
                    result = Some(index);
                }
            }
        });
        start = end;
    }
    result
}

fn action_button(ui: &mut Ui, label: &str, action: Action) -> Response {
    let dark = ui.visuals().dark_mode;
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            let surface = if dark { theme::INK_HOVER } else { theme::PAPER };
            let foreground = if dark { theme::WHITE } else { theme::INK };
            let (fill, border, color) = match action {
                Action::Primary => (theme::LIME, theme::LIME, theme::INK),
                Action::Secondary => (Color32::TRANSPARENT, theme::SOFT_INK, foreground),
                Action::Ghost => (Color32::TRANSPARENT, Color32::TRANSPARENT, foreground),
            };
            widgets.inactive.bg_fill = fill;
            widgets.inactive.weak_bg_fill = fill;
            widgets.inactive.bg_stroke = Stroke::new(1.0, border);
            widgets.inactive.fg_stroke = Stroke::new(1.0, color);
            widgets.hovered.bg_fill = if matches!(action, Action::Primary) {
                theme::LIME
            } else {
                surface
            };
            widgets.hovered.weak_bg_fill = widgets.hovered.bg_fill;
            widgets.hovered.bg_stroke = Stroke::new(
                1.0,
                if matches!(action, Action::Primary) {
                    theme::INK
                } else {
                    if dark {
                        theme::SOFT_SIGNAL
                    } else {
                        theme::SOFT_INK
                    }
                },
            );
            widgets.hovered.fg_stroke = Stroke::new(1.0, color);
            widgets.active.bg_fill = if matches!(action, Action::Primary) {
                theme::LIME
            } else {
                surface
            };
            widgets.active.weak_bg_fill = widgets.active.bg_fill;
            widgets.active.bg_stroke = Stroke::new(2.0, theme::LIME);
            widgets.active.fg_stroke = Stroke::new(1.0, color);
            ui.add(
                egui::Button::new(
                    egui::RichText::new(label)
                        .font(theme::semibold(theme::BODY))
                        .color(color),
                )
                .min_size(egui::vec2(0.0, theme::TARGET))
                .corner_radius(egui::CornerRadius::same(8)),
            )
        })
        .inner;
    focus_ring(ui, &response);
    response
}

pub fn draw_icon(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    let point = |x: f32, y: f32| {
        Pos2::new(
            rect.left() + x * rect.width() / 24.0,
            rect.top() + y * rect.height() / 24.0,
        )
    };
    let stroke = Stroke::new((rect.width() / 24.0 * 1.7).max(1.5), color);
    let line = |points: &[(f32, f32)]| {
        painter.add(egui::Shape::line(
            points.iter().map(|&(x, y)| point(x, y)).collect(),
            stroke,
        ));
    };
    let circle = |x, y, radius| {
        painter.circle_stroke(point(x, y), radius * rect.width() / 24.0, stroke);
    };
    match icon {
        Icon::Chats => line(&[
            (4., 5.),
            (20., 5.),
            (20., 16.),
            (10., 16.),
            (5., 20.),
            (5., 16.),
            (4., 16.),
            (4., 5.),
        ]),
        Icon::Contacts => {
            circle(9., 8., 3.);
            line(&[(3., 19.), (4., 15.), (9., 13.), (14., 15.), (15., 19.)]);
            line(&[(16., 5.), (19., 7.), (19., 10.), (16., 12.)]);
            line(&[(17., 14.), (21., 17.), (21., 19.)]);
        }
        Icon::Account => {
            circle(12., 8., 4.);
            line(&[
                (4., 21.),
                (5., 17.),
                (9., 14.),
                (15., 14.),
                (19., 17.),
                (20., 21.),
            ]);
        }
        Icon::Protection | Icon::Shield => {
            line(&[
                (12., 2.),
                (21., 6.),
                (20., 14.),
                (17., 19.),
                (12., 22.),
                (7., 19.),
                (4., 14.),
                (3., 6.),
                (12., 2.),
            ]);
            line(&[(8., 12.), (11., 15.), (16., 9.)]);
        }
        Icon::Lookup => {
            circle(10., 10., 6.);
            line(&[(14.5, 14.5), (21., 21.)]);
        }
        Icon::Settings => {
            circle(12., 12., 5.);
            circle(12., 12., 2.);
            for (x, y) in [
                (12., 2.),
                (19., 5.),
                (22., 12.),
                (19., 19.),
                (12., 22.),
                (5., 19.),
                (2., 12.),
                (5., 5.),
            ] {
                line(&[(12. + (x - 12.) * 0.65, 12. + (y - 12.) * 0.65), (x, y)]);
            }
        }
    }
}

pub fn account_footer(ui: &mut Ui, ready: bool) {
    ui.separator();
    ui.horizontal(|ui| {
        let (rect, _) =
            ui.allocate_exact_size(egui::Vec2::splat(theme::TARGET), egui::Sense::hover());
        ui.painter().circle_filled(
            rect.center(),
            rect.width() * 0.5,
            if ui.visuals().dark_mode {
                theme::INK_HOVER
            } else {
                theme::PAPER
            },
        );
        draw_icon(
            ui.painter(),
            Rect::from_center_size(rect.center(), egui::Vec2::splat(theme::ICON_SMALL)),
            Icon::Account,
            text_color(ui, true),
        );
        ui.vertical(|ui| {
            ui.label(
                egui::RichText::new("Local account")
                    .font(theme::semibold(theme::BODY))
                    .color(text_color(ui, false)),
            );
            text(
                ui,
                if ready { "Ready" } else { "Not set up" },
                FontId::proportional(theme::META),
                text_color(ui, true),
                theme::META_LINE,
                false,
            );
        });
    });
}
