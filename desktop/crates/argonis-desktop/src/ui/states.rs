//! Ce que montre un écran sans tableau à montrer (vide, erreur), les bandeaux au-dessus d'un
//! tableau, et l'arrivée des données : une trame qui se retire, sans rien déplacer.

use eframe::egui::{self, Color32, ColorImage, Pos2, Rect, TextureHandle, TextureOptions, Vec2};

use super::widgets::{self as w, ButtonKind};
use super::{cell, icons, motion, theme};
use crate::common::{num, text};
use crate::table::Tone;

/// Durée de l'arrivée des données
const REVEAL: f32 = 0.22;
/// Côté d'un point de la trame, en points d'écran
const DOT: f32 = 2.0;

/// Un écran vide : ce qui se passe, pourquoi, et ce qu'on peut faire. Rend le bouton cliqué.
pub fn empty(ui: &mut egui::Ui, icon: icons::Icon, (title, hint): (&str, &str), buttons: &[&str]) -> Option<usize> {
    let mut out = None;
    let top = (ui.available_height() * 0.2).min(120.0);
    ui.add_space(top);
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(56.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 0.0, theme::PANEL);
        icons::paint(ui.painter(), icon, rect.shrink(16.0), theme::SUB);
        ui.add_space(theme::S3);
        ui.label(theme::F_MD.rich(text::line(title), theme::TEXT));
        ui.add_space(theme::S1);
        ui.allocate_ui(Vec2::new(440.0, 0.0), |ui| {
            ui.add(egui::Label::new(theme::T_13.rich(text::clean(hint), theme::SUB)).wrap());
        });
        ui.add_space(theme::S3);
        ui.horizontal(|ui| {
            // Centrer la rangée de boutons : leur largeur n'est connue qu'après dessin
            let id = ui.scope_id().with(("empty-buttons", title));
            let width: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(0.0);
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            let before = ui.cursor().left();
            for (i, label) in buttons.iter().enumerate() {
                let kind = if i == 0 { ButtonKind::Primary } else { ButtonKind::Secondary };
                if w::button(ui, label, kind).clicked() {
                    out = Some(i);
                }
            }
            let used = ui.cursor().left() - before;
            ui.data_mut(|d| d.insert_temp(id, used));
        });
    });
    out
}

/// Un bandeau d'une ligne : une marque, une phrase, et un bouton facultatif ; rend vrai au clic
pub fn banner(ui: &mut egui::Ui, tone: Tone, message: &str, action: Option<&str>) -> bool {
    let mut clicked = false;
    let ink = cell::color(tone);
    egui::Frame::new().fill(theme::tint(ink, 0.08)).inner_margin(egui::Margin::symmetric(12, 5)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let (mark, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
            ui.painter().rect_filled(mark, 0.0, ink);
            clicked = action.is_some_and(|label| w::button(ui, label, ButtonKind::Secondary).clicked());
            ui.add(egui::Label::new(theme::T_13.rich(text::clean(message), theme::TEXT)).wrap());
        });
    });
    clicked
}

/// Une trame de Bayer de 4 × 4 dont `level` cases sur 16 gardent la couleur du fond
fn pattern(level: u8) -> ColorImage {
    const BAYER: [u8; 16] = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
    let pixels = BAYER.iter().map(|&b| if b < level { theme::BG } else { Color32::TRANSPARENT }).collect();
    ColorImage::new([4, 4], pixels)
}

fn texture(ctx: &egui::Context, level: u8) -> TextureHandle {
    let id = egui::Id::unique(("reveal", level));
    if let Some(t) = ctx.data(|d| d.get_temp::<TextureHandle>(id)) {
        return t;
    }
    let t = ctx.load_texture("reveal", pattern(level), TextureOptions::NEAREST_REPEAT);
    ctx.data_mut(|d| d.insert_temp(id, t.clone()));
    t
}

/// Les données sont arrivées à `since` : la trame qui les couvre s'éclaircit par paliers
pub fn reveal(ui: &egui::Ui, rect: Rect, since: f64) {
    let age = num::f32_of_f64(ui.input(|i| i.time) - since);
    if !motion::enabled() || !(0.0..REVEAL).contains(&age) {
        return;
    }
    ui.ctx().request_repaint();
    let level = num::u8_of((1.0 - age / REVEAL) * 16.0).clamp(1, 16);
    let tex = texture(ui.ctx(), level);
    let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(rect.width() / (4.0 * DOT), rect.height() / (4.0 * DOT)));
    ui.painter().image(tex.id(), rect, uv, Color32::WHITE);
}
