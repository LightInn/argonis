//! Les icônes, dessinées au trait dans un carré de 0 à 1 (aucune image à embarquer, nette à
//! toute échelle) : `paint(painter, icon, rect, couleur)`.

use crate::common::num;
use eframe::egui::{self, Color32, Pos2, Rect, Shape, Stroke, Vec2};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Overview,
    /// Une horloge : l'historique
    History,
    Findings,
    Server,
    Plus,
    Settings,
    Search,
    Refresh,
    Close,
    Check,
    ChevronRight,
    ChevronDown,
    ChevronUp,
    ChevronUpDown,
    Shield,
    Download,
    Warning,
    Command,
    Lock,
    Link,
    Image,
}

/// Dessine `icon` dans `rect` (carré) ; l'épaisseur du trait suit la taille.
pub fn paint(p: &egui::Painter, icon: Icon, rect: Rect, color: Color32) {
    let s = rect.width().min(rect.height());
    let w = (s / 12.0).clamp(1.2, 2.2);
    let stroke = Stroke::new(w, color);
    let o = rect.center() - Vec2::splat(s / 2.0);
    let pt = |x: f32, y: f32| Pos2::new(o.x + x * s, o.y + y * s);
    let line = |pts: &[(f32, f32)]| {
        p.add(Shape::line(pts.iter().map(|&(x, y)| pt(x, y)).collect(), stroke));
    };
    let closed = |pts: &[(f32, f32)]| {
        p.add(Shape::closed_line(pts.iter().map(|&(x, y)| pt(x, y)).collect(), stroke));
    };
    let round = num::u8_of(s * 0.09);
    match icon {
        Icon::Overview => {
            for (x, y) in [(0.12, 0.12), (0.56, 0.12), (0.12, 0.56), (0.56, 0.56)] {
                p.rect_stroke(
                    Rect::from_min_size(pt(x, y), Vec2::splat(s * 0.32)),
                    round,
                    stroke,
                    egui::StrokeKind::Inside,
                );
            }
        }
        Icon::Findings => {
            closed(&[(0.5, 0.08), (0.9, 0.84), (0.1, 0.84)]);
            line(&[(0.5, 0.38), (0.5, 0.6)]);
            p.circle_filled(pt(0.5, 0.73), w * 0.7, color);
        }
        Icon::Server => {
            for y in [0.14, 0.58] {
                p.rect_stroke(
                    Rect::from_min_size(pt(0.12, y), Vec2::new(s * 0.76, s * 0.28)),
                    round,
                    stroke,
                    egui::StrokeKind::Inside,
                );
                p.circle_filled(pt(0.26, y + 0.14), w * 0.6, color);
            }
        }
        Icon::Plus => {
            line(&[(0.5, 0.16), (0.5, 0.84)]);
            line(&[(0.16, 0.5), (0.84, 0.5)]);
        }
        Icon::Settings => {
            // trois curseurs
            for (y, x) in [(0.24, 0.66), (0.5, 0.34), (0.76, 0.6)] {
                line(&[(0.1, y), (0.9, y)]);
                p.circle_filled(pt(x, y), s * 0.1, color);
            }
        }
        Icon::Search => {
            p.circle_stroke(pt(0.43, 0.43), s * 0.27, stroke);
            line(&[(0.63, 0.63), (0.88, 0.88)]);
        }
        Icon::Refresh => {
            let c = pt(0.5, 0.5);
            let rad = s * 0.34;
            let n = 20;
            let pts: Vec<Pos2> = (0..=n)
                .map(|i| {
                    let a = -0.6 + (num::f32_of(i) / num::f32_of(n)) * 5.0;
                    c + Vec2::new(a.cos(), a.sin()) * rad
                })
                .collect();
            p.add(Shape::line(pts, stroke));
            line(&[(0.84, 0.12), (0.84, 0.36), (0.6, 0.36)]);
        }
        Icon::Close => {
            line(&[(0.22, 0.22), (0.78, 0.78)]);
            line(&[(0.78, 0.22), (0.22, 0.78)]);
        }
        Icon::Check => line(&[(0.18, 0.52), (0.42, 0.74), (0.84, 0.26)]),
        Icon::ChevronRight => line(&[(0.36, 0.2), (0.66, 0.5), (0.36, 0.8)]),
        Icon::ChevronDown => line(&[(0.2, 0.36), (0.5, 0.66), (0.8, 0.36)]),
        Icon::ChevronUp => line(&[(0.2, 0.64), (0.5, 0.34), (0.8, 0.64)]),
        Icon::ChevronUpDown => {
            line(&[(0.28, 0.38), (0.5, 0.16), (0.72, 0.38)]);
            line(&[(0.28, 0.62), (0.5, 0.84), (0.72, 0.62)]);
        }
        Icon::Shield => {
            closed(&[(0.5, 0.08), (0.86, 0.22), (0.86, 0.52), (0.5, 0.92), (0.14, 0.52), (0.14, 0.22)]);
            line(&[(0.34, 0.5), (0.46, 0.62), (0.68, 0.38)]);
        }
        Icon::Download => {
            line(&[(0.5, 0.12), (0.5, 0.64)]);
            line(&[(0.28, 0.44), (0.5, 0.66), (0.72, 0.44)]);
            line(&[(0.14, 0.86), (0.86, 0.86)]);
        }
        Icon::History => {
            let c = pt(0.5, 0.5);
            p.circle_stroke(c, s * 0.38, stroke);
            line(&[(0.5, 0.26), (0.5, 0.5), (0.68, 0.6)]);
        }
        Icon::Warning => {
            closed(&[(0.5, 0.1), (0.92, 0.86), (0.08, 0.86)]);
            line(&[(0.5, 0.4), (0.5, 0.62)]);
        }
        Icon::Command => {
            p.rect_stroke(
                Rect::from_min_size(pt(0.14, 0.14), Vec2::splat(s * 0.72)),
                round,
                stroke,
                egui::StrokeKind::Inside,
            );
            line(&[(0.34, 0.66), (0.5, 0.5), (0.34, 0.34)]);
            line(&[(0.54, 0.68), (0.68, 0.68)]);
        }
        Icon::Lock => {
            p.rect_stroke(
                Rect::from_min_size(pt(0.2, 0.44), Vec2::new(s * 0.6, s * 0.44)),
                round,
                stroke,
                egui::StrokeKind::Inside,
            );
            line(&[(0.32, 0.44), (0.32, 0.3), (0.38, 0.16), (0.5, 0.12), (0.62, 0.16), (0.68, 0.3), (0.68, 0.44)]);
        }
        Icon::Link => {
            p.rect_stroke(
                Rect::from_min_size(pt(0.08, 0.34), Vec2::new(s * 0.46, s * 0.32)),
                num::u8_of(s * 0.16),
                stroke,
                egui::StrokeKind::Inside,
            );
            p.rect_stroke(
                Rect::from_min_size(pt(0.46, 0.34), Vec2::new(s * 0.46, s * 0.32)),
                num::u8_of(s * 0.16),
                stroke,
                egui::StrokeKind::Inside,
            );
        }
        Icon::Image => {
            p.rect_stroke(
                Rect::from_min_size(pt(0.1, 0.18), Vec2::new(s * 0.8, s * 0.64)),
                round,
                stroke,
                egui::StrokeKind::Inside,
            );
            line(&[(0.14, 0.72), (0.4, 0.46), (0.58, 0.64), (0.7, 0.54), (0.86, 0.7)]);
            p.circle_filled(pt(0.7, 0.34), w * 0.8, color);
        }
    }
}
