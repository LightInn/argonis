//! La page, ses en-têtes, ses grilles.

use super::{Rect, Sense, Vec2, egui, fx, galley, theme};
use crate::common::num;

static SHOT_SCROLL: std::sync::OnceLock<Option<f32>> = std::sync::OnceLock::new();

/// Le contenu d'une page : défilement vertical, colonne centrée de `CONTENT_MAX` au plus, avec
/// `GUTTER` de chaque côté.
/// Place à garder sous chaque page pour le dock flottant (0 quand il n'est pas affiché)
pub static DOCK_ROOM: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn page<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]);
    // Les captures (`--screenshot`) peuvent montrer le bas d'une page : `ARGONIS_SCROLL=<pixels>`
    if let Some(y) = SHOT_SCROLL.get_or_init(|| std::env::var("ARGONIS_SCROLL").ok().and_then(|v| v.parse().ok())) {
        area = area.vertical_scroll_offset(*y);
    }
    area.show(ui, |ui| {
        let avail = ui.available_width();
        let gutter = if avail < 640.0 { theme::S4 } else { theme::GUTTER };
        let w = (avail - 2.0 * gutter).clamp(240.0, theme::CONTENT_MAX);
        let side = ((avail - w) / 2.0).max(0.0);
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.horizontal_top(|ui| {
            ui.add_space(side);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(theme::S2, theme::S2);
                ui.set_width(w);
                ui.add_space(theme::S5);
                let r = add(ui);
                ui.add_space(theme::S6 + num::f32_of_u32(DOCK_ROOM.load(std::sync::atomic::Ordering::Relaxed)));
                r
            })
            .inner
        })
        .inner
    })
    .inner
}

/// L'en-tête d'une page : sur-titre, titre, sous-titre, actions à droite (sous le titre sur une
/// fenêtre étroite).
pub fn page_header(ui: &mut egui::Ui, eyebrow: &str, title: &str, subtitle: &str, actions: impl FnOnce(&mut egui::Ui)) {
    let narrow = ui.available_width() < 700.0;
    let left = |ui: &mut egui::Ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        if !eyebrow.is_empty() {
            ui.label(theme::T_2XS.rich(eyebrow, theme::SUB));
        }
        ui.label(theme::F_LG.rich(title, theme::TEXT));
        if !subtitle.is_empty() {
            ui.add(egui::Label::new(theme::T_SM.rich(subtitle, theme::SUB)).truncate());
        }
    };
    if narrow {
        ui.vertical(left);
        ui.add_space(theme::S2);
        ui.horizontal_wrapped(actions);
    } else {
        ui.horizontal(|ui| {
            ui.vertical(left);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), actions);
        });
    }
    ui.add_space(theme::S3);
}

/// Un titre de section : légende en capitales suivie d'un filet tramé qui s'estompe.
pub fn section_title(ui: &mut egui::Ui, text: &str, note: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::hover());
    let g = galley(ui, theme::T_CARD_HEAD, text, theme::TEXT, rect.width() * 0.6);
    let w = g.size().x;
    ui.painter().galley(egui::pos2(rect.left(), rect.center().y - g.size().y / 2.0), g, theme::TEXT);
    let mut x = rect.left() + w + theme::S2;
    if !note.is_empty() {
        let n = galley(ui, theme::T_XS, note, theme::SUB, rect.width() * 0.4);
        let nw = n.size().x;
        ui.painter().galley(egui::pos2(x, rect.center().y - n.size().y / 2.0), n, theme::SUB);
        x += nw + theme::S2;
    }
    if x + 24.0 < rect.right() {
        fx::dither_rule(
            ui.painter(),
            Rect::from_min_max(egui::pos2(x, rect.center().y - 1.0), egui::pos2(rect.right(), rect.center().y + 1.0)),
            theme::MUTED,
        );
    }
}

/// Une barre d'outils : contrôles alignés qui passent à la ligne.
pub fn toolbar<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(theme::GAP_CTRL, theme::GAP_CTRL);
        add(ui)
    })
    .inner
}

/// Combien de colonnes de `min_w` au moins tiennent dans `avail`, et leur largeur.
pub fn grid_fit(avail: f32, min_w: f32, gap: f32, max_cols: usize) -> (usize, f32) {
    let n = num::usize_of(((avail + gap) / (min_w + gap)).floor()).clamp(1, max_cols.max(1));
    (n, ((avail - gap * num::f32_of(n - 1)) / num::f32_of(n)).max(1.0))
}

/// Une grille responsive : autant de colonnes (`max_cols` au plus, `min_w` de large au moins) que
/// la largeur en permet.
pub fn grid(
    ui: &mut egui::Ui,
    (min_w, max_cols): (f32, usize),
    gap: f32,
    n: usize,
    mut cell: impl FnMut(&mut egui::Ui, usize, f32),
) {
    let (cols, w) = grid_fit(ui.available_width(), min_w, gap, max_cols);
    let mut i = 0;
    while i < n {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for _ in 0..cols {
                if i >= n {
                    break;
                }
                ui.allocate_ui_with_layout(Vec2::new(w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_width(w);
                    cell(ui, i, w);
                });
                i += 1;
            }
        });
        if i < n {
            ui.add_space(gap);
        }
    }
}

/// Deux colonnes côte à côte (`left_share` de la largeur à gauche), l'une sous l'autre quand la
/// largeur est sous `min_total`.
pub fn columns2(
    ui: &mut egui::Ui,
    (min_total, gap, left_share): (f32, f32, f32),
    left: impl FnOnce(&mut egui::Ui),
    right: impl FnOnce(&mut egui::Ui),
) {
    let avail = ui.available_width();
    if avail < min_total {
        left(ui);
        ui.add_space(gap);
        right(ui);
        return;
    }
    let lw = ((avail - gap) * left_share).floor();
    let rw = avail - gap - lw;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.allocate_ui_with_layout(Vec2::new(lw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.set_width(lw);
            left(ui);
        });
        ui.allocate_ui_with_layout(Vec2::new(rw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.set_width(rw);
            right(ui);
        });
    });
}

/// « 128 failles » sous la barre de filtres ; dit quand la liste est coupée par la limite.
pub fn result_count(ui: &mut egui::Ui, n: usize, limit: usize) {
    let text = if limit > 0 && n >= limit {
        format!("{n} failles affichées — la liste est limitée, affinez les filtres pour voir le reste")
    } else if n == 1 {
        "1 faille".to_owned()
    } else {
        format!("{n} failles")
    };
    ui.label(theme::T_XS.rich(text, theme::SUB));
}
