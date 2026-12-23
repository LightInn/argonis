//! Les contrôles partagés. Tout ce qui se clique réagit à la souris de la même façon : un fondu
//! court de la couleur, un curseur main, un anneau turquoise quand il a le clavier.

use std::sync::Arc;

use eframe::egui::{self, Color32, Galley, Rect, Sense, Stroke, Vec2};

use super::gel;
use super::theme::{self, Type};
use super::{icons::Icon, motion};

mod controls;
mod feedback;

pub use controls::*;
pub use feedback::*;

/// 0 → 1 pendant que `hovered` est vrai (fondu de survol).
pub fn hover_t(ui: &egui::Ui, id: egui::Id, hovered: bool) -> f32 {
    motion::hover(ui.ctx(), id.with("hover_t"), hovered)
}

/// Curseur main sur ce qui se clique.
pub fn hand(ui: &egui::Ui, resp: &egui::Response) {
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
}

/// Un texte mis en page sur une ligne, coupé par « … » à `max_width`.
pub fn galley(ui: &egui::Ui, ty: Type, text: &str, color: Color32, max_width: f32) -> Arc<Galley> {
    let text = if ty.caps { text.to_uppercase() } else { text.to_owned() };
    let mut job = egui::text::LayoutJob::single_section(text, ty.format(color));
    job.wrap = egui::text::TextWrapping {
        max_width: max_width.max(8.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    ui.fonts_mut(|f| f.layout_job(job))
}

pub fn stroke(c: Color32) -> Stroke {
    Stroke::new(1.0, c)
}

pub fn icon_square(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    super::icons::paint(ui.painter(), icon, rect, color);
}

pub fn rule(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    theme::divide_h(ui.painter(), rect.x_range(), rect.top());
}
