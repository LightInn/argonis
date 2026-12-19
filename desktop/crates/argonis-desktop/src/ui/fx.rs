//! Les petits traits du décor : filets, veines de marbre, chargement en gouttes, reflet des squelettes.

use crate::common::num;
use eframe::egui::{self, Color32, Rect, Stroke, Vec2};

use super::{motion, theme};

/// Un filet vertical (à côté du rail)
pub fn groove_v(p: &egui::Painter, x: f32, y: egui::Rangef) {
    p.vline(p.round_to_pixel_center(x), y, Stroke::new(1.0, theme::BORDER));
}

/// Un filet horizontal (sous une barre)
pub fn groove_h(p: &egui::Painter, x: egui::Rangef, y: f32) {
    p.hline(x, p.round_to_pixel_center(y), Stroke::new(1.0, theme::BORDER));
}

/// Une veine de marbre : un filet qui ondule doucement et s'estompe vers la droite (la queue d'un
/// titre de section)
pub fn dither_rule(p: &egui::Painter, rect: Rect, color: Color32) {
    let steps = num::usize_of(rect.width() / 6.0).clamp(2, 160);
    let mid = rect.center().y;
    let mut prev: Option<egui::Pos2> = None;
    for i in 0..=steps {
        let t = num::f32_of(i) / num::f32_of(steps);
        let x = rect.left() + t * rect.width();
        let at = egui::pos2(x, mid + (x * 0.045).sin() * 1.6 + (x * 0.017).sin() * 1.2);
        if let Some(from) = prev {
            let fade = (1.0 - t).powf(1.4);
            p.line_segment([from, at], Stroke::new(1.3, color.gamma_multiply(fade * 0.9)));
        }
        prev = Some(at);
    }
}

/// Une marque de page ou de sélection : plus de trame, une teinte douce (gérée par `gel`)
pub const WASH: Color32 = Color32::from_rgb(0x6a, 0x52, 0x3a);

/// Trois gouttes qui enflent l'une après l'autre : le chargement
pub fn ascii_loader(ui: &mut egui::Ui, _width_chars: usize, color: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(40.0, 18.0), egui::Sense::hover());
    let phase = motion::cycle(ui.ctx(), 1.1).unwrap_or(0.3);
    for i in 0..3 {
        let k = (phase * std::f32::consts::TAU - num::f32_of(i) * 0.9).sin() * 0.5 + 0.5;
        let r = 3.0 + 2.6 * k * k;
        ui.painter().circle_filled(
            egui::pos2(rect.left() + 7.0 + num::f32_of(i) * 13.0, rect.center().y),
            r,
            color.gamma_multiply(0.55 + 0.45 * k),
        );
    }
    resp
}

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
