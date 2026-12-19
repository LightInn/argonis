//! Les surfaces d'Atlas : des aplats nets, un filet de 1 px, aucune ombre portée. Le seul relief
//! de l'interface est l'ombre tramée des metasquares (`ui::meta`).
//!
//! Une surface se peint là où on l'appelle. Pour une surface qui passe sous un contenu déjà
//! posé (une carte, un champ de texte), on réserve sa place avant le contenu (`reserve`) et on
//! la remplit après (`surface_at`), comme le fait `egui::Frame`.

use crate::common::num;
use eframe::egui::{self, Color32, Rect, Shape, Stroke, StrokeKind, layers::ShapeIdx};

use super::theme;

/// Le rôle d'une surface
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// Une carte, un bouton : un aplat et son filet
    Raised,
    /// Un creux : champs, pistes
    Inset,
    /// Une teinte sans filet : survol d'une ligne, sélection
    Wash,
}

/// À appeler en premier à chaque image : pose le fond de la fenêtre.
pub fn begin_frame(ui: &egui::Ui, window_radius: f32) {
    let screen = ui.ctx().content_rect();
    ui.painter().rect_filled(screen, theme::r(num::u8_of(window_radius)), theme::BG);
}

fn shape(rect: Rect, style: Style, radius: f32, color: Color32, hover: f32) -> Shape {
    let radius = theme::r(num::u8_of(radius.clamp(0.0, f32::from(theme::R_LG))));
    let stroke = match style {
        Style::Raised => Stroke::new(1.0, theme::lerp(theme::BORDER, theme::BORDER_HI, hover)),
        Style::Inset => Stroke::new(1.0, theme::lerp(theme::BORDER, theme::CONTROL_BORDER, hover)),
        Style::Wash => Stroke::NONE,
    };
    Shape::Rect(egui::epaint::RectShape::new(rect, radius, color, stroke, StrokeKind::Inside))
}

/// Peint une surface maintenant. `hover` (0..1) éclaire son filet ; `_lift` est gardé pour les
/// appelants de l'ancienne matière et ne fait rien.
pub fn surface(ui: &egui::Ui, rect: Rect, style: Style, radius: f32, color: Color32, hover: f32, _lift: f32) {
    if !rect.intersects(ui.clip_rect()) {
        return;
    }
    ui.painter().add(shape(rect, style, radius, color, hover));
}

/// Réserve la place d'une surface qui passera sous ce qui va être peint.
pub fn reserve(ui: &egui::Ui) -> ShapeIdx {
    ui.painter().add(Shape::Noop)
}

/// Remplit une place réservée par `reserve`.
pub fn surface_at(ui: &egui::Ui, idx: ShapeIdx, rect: Rect, style: Style, radius: f32, color: Color32, hover: f32) {
    ui.painter().set(idx, shape(rect, style, radius, color, hover));
}
