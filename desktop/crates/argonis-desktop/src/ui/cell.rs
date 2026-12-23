//! Le dessin d'une cellule, et de son squelette : mêmes marges, mêmes tailles, mêmes places.

use std::sync::Arc;

use eframe::egui::{self, Color32, Galley, Pos2, Rect, Stroke, StrokeKind, Vec2};

use super::theme;
use super::widgets::galley;
use crate::common::{num, text};
use crate::table::{Cell, Shape, Tone};

/// Marge horizontale d'une cellule
pub const PAD: f32 = 12.0;

pub const fn color(tone: Tone) -> Color32 {
    match tone {
        Tone::Neutral => theme::TEXT,
        Tone::Muted => theme::SUB,
        Tone::Danger => theme::ROSE,
        Tone::High => theme::ORANGE,
        Tone::Warn => theme::GOLD,
        Tone::Ok => theme::SAGE,
        Tone::Accent => theme::PRIMARY,
    }
}

fn line(ui: &egui::Ui, ty: theme::Type, s: &str, ink: Color32, width: f32) -> Arc<Galley> {
    galley(ui, ty, &text::line(s), ink, width)
}

/// Pose `g` à gauche de `rect`, centré en hauteur ; rend sa largeur
fn left(p: &egui::Painter, rect: Rect, g: Arc<Galley>) -> f32 {
    let w = g.size().x;
    p.galley(Pos2::new(rect.left(), rect.center().y - g.size().y / 2.0), g, theme::TEXT);
    w
}

pub fn paint(ui: &egui::Ui, rect: Rect, cell: &Cell<'_>) {
    let inner = rect.shrink2(Vec2::new(PAD, 0.0));
    let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    let w = inner.width();
    match cell {
        Cell::Empty => {}
        Cell::Text(s, tone) => {
            left(&p, inner, line(ui, theme::T_13, s, color(*tone), w));
        }
        Cell::Mono(s, tone) => {
            left(&p, inner, line(ui, theme::T_13.mono(), s, color(*tone), w));
        }
        Cell::Lines(top, bottom, tone) => lines(ui, &p, inner, (top, bottom), *tone),
        Cell::Score(score, tone) => score_cell(ui, &p, inner, *score, color(*tone)),
        Cell::Badge(s, tone) => {
            badge(ui, &p, inner.left_center(), s, (color(*tone), w));
        }
        Cell::Dot(s, tone) => {
            let mark = Rect::from_center_size(Pos2::new(inner.left() + 4.0, inner.center().y), Vec2::splat(8.0));
            p.rect_filled(mark, 0.0, color(*tone));
            let label = line(ui, theme::T_13, s, theme::TEXT, w - 16.0);
            left(&p, inner.with_min_x(inner.left() + 16.0), label);
        }
        Cell::Marks(marks) => {
            let mut x = inner.left();
            for (mark, tone) in marks {
                x += badge(ui, &p, Pos2::new(x, inner.center().y), mark, (color(*tone), inner.right() - x)) + 4.0;
            }
        }
        Cell::Switch(on) => switch(&p, inner.left_center(), *on),
    }
}

/// Deux lignes : la principale, puis la discrète
fn lines(ui: &egui::Ui, p: &egui::Painter, inner: Rect, (top, bottom): (&str, &str), tone: Tone) {
    let w = inner.width();
    let first = line(ui, theme::T_13.strong(), top, theme::TEXT, w);
    if bottom.is_empty() {
        left(p, inner, first);
        return;
    }
    let second = line(ui, theme::T_XS, bottom, color(tone), w);
    let h = first.size().y + second.size().y;
    let y = inner.center().y - h / 2.0;
    let below = y + first.size().y;
    p.galley(Pos2::new(inner.left(), y), first, theme::TEXT);
    p.galley(Pos2::new(inner.left(), below), second, theme::SUB);
}

/// La note de priorité : le chiffre et sa jauge
fn score_cell(ui: &egui::Ui, p: &egui::Painter, inner: Rect, score: u32, ink: Color32) {
    let number = galley(ui, theme::T_13.strong(), &score.to_string(), ink, 40.0);
    left(p, inner, number);
    let track = Rect::from_min_size(Pos2::new(inner.left() + 30.0, inner.center().y - 2.0), Vec2::new(36.0, 4.0));
    p.rect_filled(track, 0.0, theme::TILE);
    let fill = track.width() * num::f32_of_u32(score.min(100)) / 100.0;
    p.rect_filled(Rect::from_min_size(track.min, Vec2::new(fill, 4.0)), 0.0, ink);
}

/// Une pastille teintée posée à `at` (bord gauche, milieu) ; rend sa largeur
pub fn badge(ui: &egui::Ui, p: &egui::Painter, at: Pos2, s: &str, (ink, max): (Color32, f32)) -> f32 {
    if s.is_empty() || max < 24.0 {
        return 0.0;
    }
    let g = line(ui, theme::T_XS.strong(), s, ink, max - 12.0);
    let size = Vec2::new(g.size().x + 12.0, 20.0);
    let rect = Rect::from_min_size(Pos2::new(at.x, at.y - 10.0), size);
    p.rect_filled(rect, theme::r(theme::R_XS), theme::tint(ink, 0.14));
    p.galley(Pos2::new(rect.left() + 6.0, rect.center().y - g.size().y / 2.0), g, ink);
    size.x
}

/// Un interrupteur dessiné (le clic sur la ligne le bascule)
pub fn switch(p: &egui::Painter, at: Pos2, on: bool) {
    let track = Rect::from_min_size(Pos2::new(at.x, at.y - 10.0), Vec2::new(36.0, 20.0));
    p.rect_filled(track, 0.0, if on { theme::PRIMARY } else { theme::INSET });
    p.rect_stroke(track, 0.0, Stroke::new(1.0, theme::BORDER_HI), StrokeKind::Inside);
    let x = track.left() + if on { 26.0 } else { 10.0 };
    let knob = Rect::from_center_size(Pos2::new(x, at.y), Vec2::splat(14.0));
    p.rect_filled(knob, 0.0, if on { Color32::WHITE } else { theme::SUB2 });
}

/// La case de sélection, discrète tant qu'on ne survole ni ne coche
pub fn checkbox(ui: &egui::Ui, center: Pos2, on: bool, near: bool) {
    let rect = Rect::from_center_size(center, Vec2::splat(14.0));
    if on {
        ui.painter().rect_filled(rect, theme::r(theme::R_XS), theme::PRIMARY);
        super::icons::paint(ui.painter(), super::icons::Icon::Check, rect, theme::ON_PRIMARY);
    } else {
        let edge = if near { theme::SUB } else { theme::MUTED };
        ui.painter().rect_stroke(rect, theme::r(theme::R_XS), Stroke::new(1.0, edge), StrokeKind::Inside);
    }
}

/// Le libellé d'un en-tête, sa flèche de tri et son rang quand plusieurs colonnes trient
pub fn header_label(ui: &egui::Ui, rect: Rect, label: &str, ink: Color32, sort: Option<(usize, bool, bool)>) {
    let inner = rect.shrink2(Vec2::new(PAD, 0.0));
    let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    let reserve = if sort.is_some() { 24.0 } else { 0.0 };
    let w = left(&p, inner, galley(ui, theme::T_XS.strong(), label, ink, inner.width() - reserve));
    let Some((rank, desc, many)) = sort else { return };
    let x = inner.left() + w + 4.0;
    let arrow = Rect::from_center_size(Pos2::new(x + 6.0, inner.center().y), Vec2::splat(11.0));
    let icon = if desc { super::icons::Icon::ChevronDown } else { super::icons::Icon::ChevronUp };
    super::icons::paint(&p, icon, arrow, theme::PRIMARY);
    if many {
        let n = galley(ui, theme::T_XS, &rank.to_string(), theme::PRIMARY, 20.0);
        p.galley(Pos2::new(x + 13.0, inner.center().y - n.size().y / 2.0), n, theme::PRIMARY);
    }
}

/// La place d'une cellule pendant le chargement. `(at, band)` : la ligne, et l'abscisse de la
/// lueur qui passe.
pub fn skeleton(p: &egui::Painter, rect: Rect, shape: Shape, (at, band): (usize, Option<f32>)) {
    let inner = rect.shrink2(Vec2::new(PAD, 0.0));
    let y = inner.center().y;
    // Des longueurs qui varient d'une ligne à l'autre, toujours les mêmes d'une image à l'autre
    let part = |k: usize| 0.45 + num::f32_of((at * 7 + k * 3 + num::usize_of(rect.left() / 40.0)) % 9) * 0.06;
    let bar = |x: f32, cy: f32, w: f32, h: f32| {
        let r = Rect::from_min_size(Pos2::new(x, cy - h / 2.0), Vec2::new(w.min(inner.right() - x).max(0.0), h));
        let glow = band.map_or(0.0, |b| (1.0 - (r.center().x - b).abs() / 140.0).clamp(0.0, 1.0));
        p.rect_filled(r, 0.0, theme::lerp(theme::TILE, theme::MUTED, glow));
    };
    let w = inner.width();
    let x = inner.left();
    match shape {
        Shape::Text | Shape::Mono => bar(x, y, w * part(0), 10.0),
        Shape::Lines => {
            bar(x, y - 8.0, w * part(0), 10.0);
            bar(x, y + 9.0, w * part(1) * 0.9, 8.0);
        }
        Shape::Score => {
            bar(x, y, 18.0, 12.0);
            bar(x + 30.0, y, 36.0, 4.0);
        }
        Shape::Badge => bar(x, y, 56.0 + 16.0 * part(0), 20.0),
        Shape::Dot => {
            bar(x, y, 8.0, 8.0);
            bar(x + 16.0, y, w * part(0) * 0.7, 10.0);
        }
        Shape::Marks => bar(x, y, 34.0, 20.0),
    }
}
