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

/// Le crayon d'une icône : des points en fractions (0..1) du carré `side` posé en `origin`
struct Pen<'a> {
    p: &'a egui::Painter,
    origin: Pos2,
    side: f32,
    stroke: Stroke,
    /// L'arrondi des rectangles
    round: u8,
}

impl Pen<'_> {
    fn at(&self, x: f32, y: f32) -> Pos2 {
        Pos2::new(self.origin.x + x * self.side, self.origin.y + y * self.side)
    }

    fn line(&self, pts: &[(f32, f32)]) {
        self.p.add(Shape::line(pts.iter().map(|&(x, y)| self.at(x, y)).collect(), self.stroke));
    }

    fn closed(&self, pts: &[(f32, f32)]) {
        self.p.add(Shape::closed_line(pts.iter().map(|&(x, y)| self.at(x, y)).collect(), self.stroke));
    }

    /// Un rectangle de coin `(x, y)` et de taille `(w, h)`, en fractions du carré
    fn rect(&self, (x, y): (f32, f32), (w, h): (f32, f32), round: u8) {
        let area = Rect::from_min_size(self.at(x, y), Vec2::new(w * self.side, h * self.side));
        self.p.rect_stroke(area, round, self.stroke, egui::StrokeKind::Inside);
    }

    /// Un point plein de rayon `r` (en points)
    fn dot(&self, (x, y): (f32, f32), r: f32) {
        self.p.circle_filled(self.at(x, y), r, self.stroke.color);
    }

    /// Un cercle de rayon `r` (en fraction du carré)
    fn ring(&self, (x, y): (f32, f32), r: f32) {
        self.p.circle_stroke(self.at(x, y), r * self.side, self.stroke);
    }

    /// Un arc de cercle centré en `(x, y)`, de l'angle `from` sur `sweep` radians
    fn arc(&self, center: (f32, f32), radius: f32, (from, sweep): (f32, f32)) {
        let center = self.at(center.0, center.1);
        let steps = 20;
        let pts: Vec<Pos2> = (0..=steps)
            .map(|step| {
                let angle = from + (num::f32_of(step) / num::f32_of(steps)) * sweep;
                center + Vec2::new(angle.cos(), angle.sin()) * radius * self.side
            })
            .collect();
        self.p.add(Shape::line(pts, self.stroke));
    }
}

/// Dessine `icon` dans `rect` (carré) ; l'épaisseur du trait suit la taille.
pub fn paint(p: &egui::Painter, icon: Icon, rect: Rect, color: Color32) {
    let side = rect.width().min(rect.height());
    let width = (side / 12.0).clamp(1.2, 2.2);
    let pen = Pen {
        p,
        origin: rect.center() - Vec2::splat(side / 2.0),
        side,
        stroke: Stroke::new(width, color),
        round: num::u8_of(side * 0.09),
    };
    match icon {
        Icon::Overview => {
            for at in [(0.12, 0.12), (0.56, 0.12), (0.12, 0.56), (0.56, 0.56)] {
                pen.rect(at, (0.32, 0.32), pen.round);
            }
        }
        Icon::Findings => {
            pen.closed(&[(0.5, 0.08), (0.9, 0.84), (0.1, 0.84)]);
            pen.line(&[(0.5, 0.38), (0.5, 0.6)]);
            pen.dot((0.5, 0.73), width * 0.7);
        }
        Icon::Server => {
            for y in [0.14, 0.58] {
                pen.rect((0.12, y), (0.76, 0.28), pen.round);
                pen.dot((0.26, y + 0.14), width * 0.6);
            }
        }
        Icon::Settings => {
            // trois curseurs
            for (y, x) in [(0.24, 0.66), (0.5, 0.34), (0.76, 0.6)] {
                pen.line(&[(0.1, y), (0.9, y)]);
                pen.dot((x, y), side * 0.1);
            }
        }
        Icon::Refresh => {
            pen.arc((0.5, 0.5), 0.34, (-0.6, 5.0));
            pen.line(&[(0.84, 0.12), (0.84, 0.36), (0.6, 0.36)]);
        }
        Icon::Check => pen.line(&[(0.18, 0.52), (0.42, 0.74), (0.84, 0.26)]),
        Icon::ChevronRight => pen.line(&[(0.36, 0.2), (0.66, 0.5), (0.36, 0.8)]),
        Icon::ChevronDown => pen.line(&[(0.2, 0.36), (0.5, 0.66), (0.8, 0.36)]),
        Icon::ChevronUp => pen.line(&[(0.2, 0.64), (0.5, 0.34), (0.8, 0.64)]),
        Icon::ChevronUpDown => {
            pen.line(&[(0.28, 0.38), (0.5, 0.16), (0.72, 0.38)]);
            pen.line(&[(0.28, 0.62), (0.5, 0.84), (0.72, 0.62)]);
        }
        Icon::Plus
        | Icon::Search
        | Icon::Close
        | Icon::Shield
        | Icon::Download
        | Icon::History
        | Icon::Warning
        | Icon::Command
        | Icon::Lock
        | Icon::Link
        | Icon::Image => {
            paint_more(&pen, icon);
        }
    }
}

/// La suite de `paint` : le plus, la loupe, la croix et les icônes d'objets
fn paint_more(pen: &Pen<'_>, icon: Icon) {
    let link_round = num::u8_of(pen.side * 0.16);
    match icon {
        Icon::Plus => {
            pen.line(&[(0.5, 0.16), (0.5, 0.84)]);
            pen.line(&[(0.16, 0.5), (0.84, 0.5)]);
        }
        Icon::Search => {
            pen.ring((0.43, 0.43), 0.27);
            pen.line(&[(0.63, 0.63), (0.88, 0.88)]);
        }
        Icon::Close => {
            pen.line(&[(0.22, 0.22), (0.78, 0.78)]);
            pen.line(&[(0.78, 0.22), (0.22, 0.78)]);
        }
        Icon::Shield => {
            pen.closed(&[(0.5, 0.08), (0.86, 0.22), (0.86, 0.52), (0.5, 0.92), (0.14, 0.52), (0.14, 0.22)]);
            pen.line(&[(0.34, 0.5), (0.46, 0.62), (0.68, 0.38)]);
        }
        Icon::Download => {
            pen.line(&[(0.5, 0.12), (0.5, 0.64)]);
            pen.line(&[(0.28, 0.44), (0.5, 0.66), (0.72, 0.44)]);
            pen.line(&[(0.14, 0.86), (0.86, 0.86)]);
        }
        Icon::History => {
            pen.ring((0.5, 0.5), 0.38);
            pen.line(&[(0.5, 0.26), (0.5, 0.5), (0.68, 0.6)]);
        }
        Icon::Warning => {
            pen.closed(&[(0.5, 0.1), (0.92, 0.86), (0.08, 0.86)]);
            pen.line(&[(0.5, 0.4), (0.5, 0.62)]);
        }
        Icon::Command => {
            pen.rect((0.14, 0.14), (0.72, 0.72), pen.round);
            pen.line(&[(0.34, 0.66), (0.5, 0.5), (0.34, 0.34)]);
            pen.line(&[(0.54, 0.68), (0.68, 0.68)]);
        }
        Icon::Lock => {
            pen.rect((0.2, 0.44), (0.6, 0.44), pen.round);
            pen.line(&[(0.32, 0.44), (0.32, 0.3), (0.38, 0.16), (0.5, 0.12), (0.62, 0.16), (0.68, 0.3), (0.68, 0.44)]);
        }
        Icon::Link => {
            pen.rect((0.08, 0.34), (0.46, 0.32), link_round);
            pen.rect((0.46, 0.34), (0.46, 0.32), link_round);
        }
        Icon::Image => {
            pen.rect((0.1, 0.18), (0.8, 0.64), pen.round);
            pen.line(&[(0.14, 0.72), (0.4, 0.46), (0.58, 0.64), (0.7, 0.54), (0.86, 0.7)]);
            pen.dot((0.7, 0.34), pen.stroke.width * 0.8);
        }
        // Dessinées par `paint`
        Icon::Overview
        | Icon::Findings
        | Icon::Server
        | Icon::Settings
        | Icon::Refresh
        | Icon::Check
        | Icon::ChevronRight
        | Icon::ChevronDown
        | Icon::ChevronUp
        | Icon::ChevronUpDown => {}
    }
}
