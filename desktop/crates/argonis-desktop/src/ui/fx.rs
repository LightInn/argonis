//! Le reflet des squelettes.

use eframe::egui::{self, Color32, Rect};

use super::motion;

/// Le reflet qui traverse un squelette
pub fn shimmer(ui: &egui::Ui, rect: Rect) {
    let Some(t) = motion::cycle(ui.ctx(), motion::SHIMMER) else { return };
    let band = rect.width() * 0.35;
    let x = rect.left() - band + t * (rect.width() + band);
    let r = Rect::from_min_max(
        egui::pos2(x.max(rect.left()), rect.top()),
        egui::pos2((x + band).min(rect.right()), rect.bottom()),
    );
    if r.is_positive() {
        ui.painter().rect_filled(r, 0, Color32::from_white_alpha(14));
    }
}
