//! Vide, chargement, erreur.

use super::{ButtonKind, Icon, Rect, Sense, Style, Vec2, button, card, card_with, egui, fx, gel, icon_square, theme};

/// Un disque en creux portant une icône : le visuel d'un état vide.
pub fn empty_disc(ui: &mut egui::Ui, icon: Icon) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
    gel::surface(ui, rect, Style::Raised, 0.0, theme::PANEL, 0.0, 0.0);
    super::super::icons::paint(
        ui.painter(),
        icon,
        Rect::from_center_size(rect.center(), Vec2::splat(24.0)),
        theme::SUB,
    );
}

/// Un état vide centré : icône, titre, explication.
pub fn empty_state(ui: &mut egui::Ui, icon: Icon, title: &str, body: &str) {
    ui.add_space(theme::S6);
    ui.vertical_centered(|ui| {
        empty_disc(ui, icon);
        ui.add_space(theme::S2);
        ui.label(theme::T_BASE.rich(title, theme::TEXT));
        ui.add_space(2.0);
        ui.add(egui::Label::new(theme::T_SM.rich(body, theme::SUB)).wrap());
    });
    ui.add_space(theme::S4);
}

/// Un état vide avec un bouton : renvoie vrai au clic.
pub fn empty_state_action(ui: &mut egui::Ui, icon: Icon, title: &str, body: &str, action: &str) -> bool {
    empty_state(ui, icon, title, body);
    let mut clicked = false;
    ui.vertical_centered(|ui| {
        clicked = button(ui, action, ButtonKind::Secondary).clicked();
    });
    ui.add_space(theme::S4);
    clicked
}

/// Un bloc gris pour un contenu qui charge.
pub fn skeleton(ui: &mut egui::Ui, size: Vec2) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    if ui.is_rect_visible(rect) {
        gel::surface(ui, rect, Style::Inset, (rect.height() / 2.0).min(10.0), theme::INSET, 0.0, 0.0);
        fx::shimmer(ui, rect);
    }
}

/// `n` lignes en forme de lignes de tableau.
pub fn skeleton_rows(ui: &mut egui::Ui, n: usize, row_h: f32) {
    let w = ui.available_width();
    for i in 0..n {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(w, row_h), Sense::hover());
        if !ui.is_rect_visible(rect) {
            continue;
        }
        fx::shimmer(ui, rect);
        let p = ui.painter();
        let y = rect.center().y;
        let long = Rect::from_min_size(egui::pos2(rect.left() + 12.0, y - 5.0), Vec2::new((w * 0.38).max(40.0), 10.0));
        p.rect_filled(long, theme::r(theme::R_XS), theme::INSET);
        p.rect_filled(
            Rect::from_min_size(egui::pos2(long.right() + theme::S5, y - 5.0), Vec2::new((w * 0.14).max(20.0), 10.0)),
            theme::r(theme::R_XS),
            theme::INSET,
        );
        p.rect_filled(
            Rect::from_min_size(egui::pos2(rect.right() - 60.0, y - 6.0), Vec2::new(48.0, 12.0)),
            theme::r(theme::R_XS),
            theme::INSET,
        );
        if i + 1 < n {
            theme::divide_h(p, rect.x_range(), rect.bottom() - 1.0);
        }
    }
}

/// Une carte qui charge : un titre et des lignes.
pub fn skeleton_card(ui: &mut egui::Ui, rows: usize) {
    card(ui, |ui| {
        skeleton(ui, Vec2::new(140.0_f32.min(ui.available_width()), 14.0));
        ui.add_space(theme::S3);
        skeleton_rows(ui, rows, 40.0);
    });
}

/// Une attente en ligne : une barre ASCII et ce qui charge.
pub fn loading(ui: &mut egui::Ui, what: &str) {
    ui.horizontal(|ui| {
        fx::ascii_loader(ui, 10, theme::PRIMARY);
        ui.label(theme::T_XS.rich(what, theme::SUB));
    });
}

/// Une erreur : bandeau rose avec un bouton « Réessayer » (renvoie vrai au clic).
pub fn error_banner(ui: &mut egui::Ui, text: &str, retry: Option<&str>) -> bool {
    let mut clicked = false;
    card_with(ui, theme::tint(theme::ROSE, 0.07), theme::ROSE.gamma_multiply(0.45), 12.0, |ui| {
        ui.horizontal(|ui| {
            icon_square(ui, Icon::Warning, 16.0, theme::ROSE);
            ui.add(egui::Label::new(theme::T_SM.rich(text, theme::ROSE_SOFT)).wrap());
            if let Some(label) = retry {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    clicked = button(ui, label, ButtonKind::Secondary).clicked();
                });
            }
        });
    });
    clicked
}
