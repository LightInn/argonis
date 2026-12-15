//! Les textures et traits du look « terminal » : filets gravés, points tramés (Bayer) qui
//! s'éclaircissent, lavis des éléments sélectionnés, barres de chargement ASCII.

use eframe::egui::{self, Color32, Rect, Shape, Stroke, Vec2};

use super::{motion, theme};

const BAYER4: [[u8; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// Seuil de la cellule (x, y) dans la trame ordonnée, dans 0..1
pub fn bayer4(x: i32, y: i32) -> f32 {
    (BAYER4[y.rem_euclid(4) as usize][x.rem_euclid(4) as usize] as f32 + 0.5) / 16.0
}

/// Un filet vertical (à côté du rail)
pub fn groove_v(p: &egui::Painter, x: f32, y: egui::Rangef) {
    p.vline(p.round_to_pixel_center(x), y, Stroke::new(1.0, theme::BORDER));
}

/// Un filet horizontal (sous une barre)
pub fn groove_h(p: &egui::Painter, x: egui::Rangef, y: f32) {
    p.hline(x, p.round_to_pixel_center(y), Stroke::new(1.0, theme::BORDER));
}

/// Un filet de points tramés qui s'estompe vers la droite (la queue d'un titre de section)
pub fn dither_rule(p: &egui::Painter, rect: Rect, color: Color32) {
    let cell = 2.0;
    let cols = (rect.width() / cell) as i32;
    let rows = (rect.height() / cell).max(1.0) as i32;
    let mut mesh = egui::Mesh::default();
    for j in 0..rows {
        for i in 0..cols {
            let k = 1.0 - i as f32 / cols.max(1) as f32;
            if bayer4(i, j) < k * k * 0.6 {
                let r = Rect::from_min_size(
                    egui::pos2(rect.left() + i as f32 * cell, rect.top() + j as f32 * cell),
                    Vec2::splat(cell * 0.5),
                );
                mesh.add_colored_rect(r, color);
            }
        }
    }
    p.add(Shape::mesh(mesh));
}

/// La couleur des cellules d'un lavis : un turquoise profond, bien sous l'encre de l'étiquette
pub const WASH: Color32 = Color32::from_rgb(0x0e, 0x4f, 0x3e);

/// La marque de ce qui est sélectionné (la page où l'on est) : un lavis de cellules dense contre le
/// bord gauche de `rect` et qui s'éclaircit vers la droite, par la trame ordonnée.
pub fn dither_wash(p: &egui::Painter, rect: Rect, color: Color32) {
    if !rect.is_positive() {
        return;
    }
    let cell = 2.0;
    let vis = rect.intersect(p.clip_rect());
    if !vis.is_positive() {
        return;
    }
    let mut mesh = egui::Mesh::default();
    let (i0, i1) = ((vis.left() / cell).floor() as i32, (vis.right() / cell).ceil() as i32);
    let (j0, j1) = ((vis.top() / cell).floor() as i32, (vis.bottom() / cell).ceil() as i32);
    for j in j0..j1 {
        for i in i0..i1 {
            let x = (i as f32 + 0.5) * cell;
            let t = ((x - rect.left()) / rect.width().max(1.0)).clamp(0.0, 1.0);
            let density = 0.62 * (1.0 - t).powf(2.4);
            if bayer4(i, j) < density {
                let r = Rect::from_min_size(egui::pos2(i as f32 * cell, j as f32 * cell), Vec2::splat(cell))
                    .intersect(rect);
                if r.is_positive() {
                    mesh.add_colored_rect(r, color);
                }
            }
        }
    }
    p.add(Shape::mesh(mesh));
}

/// Une barre de chargement en ASCII : `[ ░▒▓█▓▒░     ]`, le bloc ombré la parcourt
pub fn ascii_loader(ui: &mut egui::Ui, width_chars: usize, color: Color32) -> egui::Response {
    let font = egui::FontId::monospace(12.0);
    let cw = ui.fonts_mut(|f| f.glyph_width(&font, 'M'));
    let n = width_chars.max(6);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(cw * (n as f32 + 2.0), 16.0), egui::Sense::hover());
    let phase = motion::cycle(ui.ctx(), 0.9).unwrap_or(0.35);
    let head = (phase * (n as f32 + 7.0)) as i32 - 4;
    let wave = ["░", "▒", "▓", "█", "▓", "▒", "░"];
    let mut s = String::from("[");
    for i in 0..n as i32 {
        let k = i - head;
        s.push_str(if (0..7).contains(&k) { wave[k as usize] } else { "·" });
    }
    s.push(']');
    ui.painter().text(rect.left_center(), egui::Align2::LEFT_CENTER, s, font, color);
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
        ui.painter().rect_filled(r, 0, Color32::from_white_alpha(7));
    }
}
