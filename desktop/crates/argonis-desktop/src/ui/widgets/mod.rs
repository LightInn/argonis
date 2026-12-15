//! Les composants partagés, chacun avec tous ses états. Tout ce qui se clique réagit à la souris
//! de la même façon : un fondu court de la couleur et de la bordure, un curseur main, un anneau
//! turquoise quand il a le clavier ; « sélectionné » est une teinte turquoise, distincte du survol.
//!
//! Un fichier par famille : `controls` (boutons, segmenté, interrupteur, champs), `cards`,
//! `layout` (page, en-têtes, grille), `table`, `states` (vide, squelettes, erreur) et `feedback`
//! (toasts, confirmation). Tout est ré-exporté ici : les appelants écrivent `widgets::button`.

use std::sync::Arc;

use eframe::egui::{self, Color32, Galley, Rect, Sense, Stroke, Vec2};

use super::gel::{self, Style};
use super::theme::{self, Type};
use super::{fx, icons::Icon, motion};

mod cards;
mod controls;
mod feedback;
mod layout;
mod states;
mod table;

pub use cards::*;
pub use controls::*;
pub use feedback::*;
pub use layout::*;
pub use states::*;
pub use table::*;

/// 0 → 1 pendant que `hovered` est vrai (fondu de survol).
pub fn hover_t(ui: &egui::Ui, id: egui::Id, hovered: bool) -> f32 {
    motion::hover(ui.ctx(), id.with("hover_t"), hovered)
}

/// Le gonflement d'une surface cliquable : elle enfle au survol, dépasse un peu sa taille avant de
/// se poser, et s'écrase tant qu'on appuie.
pub fn lift(ui: &egui::Ui, resp: &egui::Response, enabled: bool) -> f32 {
    let target = if !enabled {
        0.0
    } else if resp.is_pointer_button_down_on() {
        -0.9
    } else if resp.hovered() {
        1.0
    } else {
        0.0
    };
    gel::jelly(ui.ctx(), resp.id.with("jelly"), target) * 0.0
}

/// Curseur main sur ce qui se clique.
pub fn hand(ui: &egui::Ui, resp: &egui::Response) {
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
}

/// Un texte mis en page sur une ligne, coupé par « … » à `max_width`.
pub fn galley(ui: &egui::Ui, ty: Type, text: &str, color: Color32, max_width: f32) -> Arc<Galley> {
    let text = if ty.caps { text.to_uppercase() } else { text.to_string() };
    let mut job = egui::text::LayoutJob::single_section(text, ty.format(color));
    job.wrap = egui::text::TextWrapping {
        max_width: max_width.max(8.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    ui.fonts_mut(|f| f.layout_job(job))
}

/// Largeur naturelle d'un texte sur une ligne.
pub fn text_width(ui: &egui::Ui, ty: Type, text: &str) -> f32 {
    galley(ui, ty, text, Color32::WHITE, f32::INFINITY).size().x
}

/// Un cadre pour un bloc de page qui arrive en fondu, à son rang dans la page.
pub fn enter_block<R>(ui: &mut egui::Ui, index: usize, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let k = motion::enter_progress(ui.ctx(), index);
    ui.scope(|ui| {
        if k < 1.0 {
            ui.set_opacity(k);
        }
        add(ui)
    })
    .inner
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

pub fn dither(ui: &mut egui::Ui, rect: Rect) {
    fx::dither_rule(ui.painter(), rect, theme::MUTED);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(min: f32, priority: u8) -> Col {
        Col { min, grow: 1.0, priority, ..Default::default() }
    }

    #[test]
    fn table_drops_low_priority_columns_first() {
        let shown =
            |width: f32, cols: &[Col]| table_layout(0.0, width, cols).iter().map(|x| x.is_some()).collect::<Vec<_>>();
        let cols = [col(200.0, 0), col(100.0, 2), col(100.0, 3), col(100.0, 1), col(100.0, 0)];
        // Tout tient : 600 de minimums + 4 écarts de 16 + 2 marges de 12 = 688
        assert_eq!(shown(688.0, &cols), vec![true; 5]);
        // Un pixel de moins : la colonne de priorité 3 part la première
        assert_eq!(shown(687.0, &cols), vec![true, true, false, true, true]);
        assert_eq!(shown(560.0, &cols), vec![true, false, false, true, true]);
        assert_eq!(shown(400.0, &cols), vec![true, false, false, false, true]);
        // La priorité 0 n'est jamais retirée : elle est écrasée
        let xs = table_layout(0.0, 200.0, &cols);
        assert!(xs[0].is_some() && xs[4].is_some());
        // À égalité, la plus à droite part la première
        let tie = [col(100.0, 0), col(100.0, 1), col(100.0, 1)];
        assert_eq!(shown(300.0, &tie), vec![true, true, false]);
    }

    #[test]
    fn table_caps_a_column_at_its_max() {
        let name = Col { min: 160.0, max: 220.0, grow: 1.0, ..Default::default() };
        let meter = Col { min: 96.0, grow: 1.0, ..Default::default() };
        let fig = Col { min: 64.0, ..Default::default() };
        let xs = table_layout(0.0, 1000.0, &[name, meter, fig]);
        let w: Vec<f32> = xs.iter().map(|x| x.unwrap().span()).collect();
        assert!((w[0] - 220.0).abs() < 0.01, "{w:?}");
        assert!((w[2] - 64.0).abs() < 0.01);
        // Étroit : sous son max, le nom grandit comme les autres
        let w0 = table_layout(0.0, 400.0, &[name, meter, fig])[0].unwrap().span();
        assert!(w0 > 160.0 && w0 < 220.0);
    }
}
