//! Cartes, pastilles et petits repères.

use super::{Color32, Rect, Sense, Stroke, Style, Type, Vec2, egui, galley, gel, hand, hover_t, motion, stroke, theme};
use crate::common::num;

/// Une carte : fond `PANEL`, bordure fine, rayon `R_LG`. Prend toute la largeur disponible.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    card_with(ui, theme::PANEL, theme::BORDER, theme::CARD_PAD, add)
}

pub fn card_with<R>(
    ui: &mut egui::Ui,
    fill: Color32,
    _border: Color32,
    pad: f32,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let idx = gel::reserve(ui);
    let out = egui::Frame::new().inner_margin(egui::Margin::same(num::i8_of(pad))).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui)
    });
    gel::surface_at(ui, (idx, out.response.rect), Style::Raised, (f32::from(theme::R_LG), fill), 0.0);
    out.inner
}

/// Une zone en creux dans une carte (un code, un résumé) : un fond plus sombre, arrondi.
pub fn inset_box<R>(ui: &mut egui::Ui, margin: egui::Margin, radius: u8, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let idx = gel::reserve(ui);
    let out = egui::Frame::new().inner_margin(margin).show(ui, add);
    gel::surface_at(ui, (idx, out.response.rect), Style::Inset, (f32::from(radius), theme::INSET), 0.0);
    out.inner
}

/// Une carte sur laquelle on clique : un cran de surface au survol, la teinte turquoise quand elle
/// est sélectionnée, une main. Renvoie la réponse de la carte entière.
pub fn click_card<R>(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    selected: bool,
    accent: Option<Color32>,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> (egui::Response, R) {
    let id = ui.scope_id().with(("click_card", id_salt));
    let idx = gel::reserve(ui);
    let inner = egui::Frame::new().inner_margin(egui::Margin::same(num::i8_of(theme::CARD_PAD) - 2)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui)
    });
    let rect = inner.response.rect;
    let resp = ui.interact(rect, id, Sense::click());
    let t = hover_t(ui, id, resp.hovered());
    let s =
        ui.ctx().animate_bool_with_time(id.with("sel"), selected, if motion::enabled() { motion::HOVER } else { 0.0 });
    let tone = accent.map_or(theme::PANEL, |a| theme::lerp(theme::PANEL, a, 0.10));
    let fill = theme::lerp(theme::lerp(tone, theme::CARD_HI, t), theme::lerp(theme::PANEL, theme::PRIMARY, 0.16), s);
    gel::surface_at(ui, (idx, rect), Style::Raised, (f32::from(theme::R_LG), fill), t.max(s));
    if s > 0.01 {
        ui.painter().rect_stroke(
            rect,
            theme::r(theme::R_LG),
            Stroke::new(1.0, theme::PRIMARY.gamma_multiply(s)),
            egui::StrokeKind::Inside,
        );
    }
    if resp.has_focus() {
        theme::focus_ring(ui.painter(), rect, theme::R_LG);
    }
    hand(ui, &resp);
    (resp, inner.inner)
}

/// Une pastille teintée (`CHIP_H`) : texte de la couleur, fond de la couleur très atténuée.
pub fn chip(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    let ty = theme::T_XS.strong();
    let g = galley(ui, ty, text, theme::SUB2, f32::INFINITY);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 30.0, theme::CHIP_H), Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().rect_filled(rect, theme::r(theme::R_SM), theme::INSET);
        ui.painter().rect_stroke(rect, theme::r(theme::R_SM), stroke(theme::BORDER), egui::StrokeKind::Inside);
        let sq = Rect::from_center_size(egui::pos2(rect.left() + 13.0, rect.center().y), Vec2::splat(8.0));
        ui.painter().rect_filled(sq, 0.0, color);
        ui.painter().galley(egui::pos2(rect.left() + 22.0, rect.center().y - g.size().y / 2.0), g, theme::SUB2);
    }
    resp
}

/// Une pastille de gravité.
pub fn severity_chip(ui: &mut egui::Ui, s: &str) -> egui::Response {
    chip(ui, theme::severity_label(s), theme::severity(s))
}

/// Un point d'état.
pub fn dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().rect_filled(Rect::from_center_size(rect.center(), Vec2::splat(8.0)), 0.0, color);
}

/// Un point suivi d'un texte.
pub fn dot_label(ui: &mut egui::Ui, color: Color32, text: &str, ty: Type, ink: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = theme::S2;
        dot(ui, color);
        ui.label(ty.rich(text, ink));
    });
}

/// Une touche de clavier (raccourcis).
pub fn kbd(ui: &mut egui::Ui, text: &str) {
    let ty = theme::T_XS.strong();
    let g = galley(ui, ty, text, theme::SUB2, f32::INFINITY);
    let (rect, _) = ui.allocate_exact_size(Vec2::new((g.size().x + 12.0).max(22.0), 20.0), Sense::hover());
    ui.painter().rect_filled(rect, theme::r(theme::R_XS), theme::INSET);
    ui.painter().rect_stroke(rect, theme::r(theme::R_XS), stroke(theme::CONTROL_BORDER), egui::StrokeKind::Inside);
    ui.painter().galley(rect.center() - g.size() / 2.0, g, theme::SUB2);
}

/// Un chiffre vedette avec sa légende, cliquable : la tuile de la vue d'ensemble.
pub fn stat_tile(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    caption: &str,
    (value, color): (u32, Color32),
    hint: &str,
) -> egui::Response {
    let (resp, ()) = click_card(ui, id, false, None, |ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.horizontal(|ui| {
            dot(ui, if value == 0 { theme::MUTED } else { color });
            ui.label(theme::T_2XS.rich(caption, theme::SUB));
        });
        let shown =
            motion::ease(ui.ctx(), ui.scope_id().with(("count", caption)), num::f32_of_u32(value), motion::DATA)
                .round();
        ui.label(theme::F_XL.rich(shown.to_string(), if value == 0 { theme::MUTED } else { color }));
        ui.label(theme::T_XS.rich(hint, theme::SUB));
    });
    resp
}

/// Une paire « légende : valeur » alignée, pour les fiches de détail.
pub fn key_value(ui: &mut egui::Ui, key: &str, add: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(96.0, 20.0), Sense::hover());
        ui.painter().galley(
            egui::pos2(rect.left(), rect.center().y - 8.0),
            galley(ui, theme::T_XS, key, theme::SUB, 96.0),
            theme::SUB,
        );
        add(ui);
    });
}
