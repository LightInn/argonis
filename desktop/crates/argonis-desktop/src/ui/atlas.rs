//! Les visualisations d'Atlas, faites de metasquares (`ui::meta`) : la carte des cibles (une île
//! par machine), la bande des failles (une colonne par faille, un bloc par paquet) et la barre
//! empilée (une part par cause). Elles peignent la forme ; la sélection, le survol et les
//! libellés passent par-dessus, sans recalculer la scène.

use crate::common::num;
use eframe::egui::{self, Color32, Rect, Sense, Vec2};

use super::meta::{self, Opts, Shadow, Sq};
use super::theme;
use super::widgets as w;

/// Une case de la carte
#[derive(Clone, Debug)]
pub struct Tile {
    pub fill: Color32,
    /// Une infobulle
    pub tip: String,
}

/// Une île : un titre et ses cases
#[derive(Clone, Debug)]
pub struct Island {
    pub title: String,
    pub tiles: Vec<Tile>,
}

/// La taille d'une case et le pas de la grille : plus grandes quand il y a peu de cibles
const fn grid(total: usize) -> (f32, f32) {
    if total <= 32 { (56.0, 66.0) } else { (40.0, 48.0) }
}
const ISLAND_GAP: f32 = 48.0;
const LABEL_H: f32 = 26.0;

/// La coordonnée d'une case : la lettre de l'île, le numéro de la case (« B03 »).
pub fn coord(island: usize, tile: usize) -> String {
    let letter = char::from(b'A' + u8::try_from(island % 26).unwrap_or(0));
    format!("{letter}{:02}", tile + 1)
}

/// Place les îles en lignes. Renvoie la hauteur totale et, par case, son rectangle relatif.
/// La place de chaque case (île, case, rectangle) et de chaque titre d'île
type Placed = (Vec<(usize, usize, Rect)>, Vec<(usize, egui::Pos2)>);

fn layout(islands: &[Island], width: f32) -> (f32, Placed) {
    let mut out = Vec::new();
    let mut titles = Vec::new();
    let (mut x, mut y, mut row_h) = (0.0f32, 0.0f32, 0.0f32);
    let (tile, pitch) = grid(islands.iter().map(|i| i.tiles.len()).sum());
    for (i, isl) in islands.iter().enumerate() {
        let count = isl.tiles.len().max(1);
        let max_cols = num::usize_of(((width + pitch - tile) / pitch).floor()).max(1);
        let cols =
            num::usize_of((num::f32_of(count) * 1.6).sqrt().ceil()).clamp(1, max_cols).max(count.min(3).min(max_cols));
        let rows = count.div_ceil(cols);
        let island_w = num::f32_of(cols) * pitch - (pitch - tile);
        let island_h = LABEL_H + num::f32_of(rows) * pitch - (pitch - tile);
        if x > 0.0 && x + island_w > width {
            x = 0.0;
            y += row_h + ISLAND_GAP;
            row_h = 0.0;
        }
        titles.push((i, egui::pos2(x, y)));
        for (t, _) in isl.tiles.iter().enumerate() {
            let (cx, cy) = (num::f32_of(t % cols), num::f32_of(t / cols));
            out.push((
                i,
                t,
                Rect::from_min_size(egui::pos2(x + cx * pitch, y + LABEL_H + cy * pitch), Vec2::splat(tile)),
            ));
        }
        x += island_w + ISLAND_GAP;
        row_h = row_h.max(island_h);
    }
    (y + row_h + 14.0, (out, titles))
}

/// La carte : renvoie la case cliquée (île, case). `selected` est encadrée d'outremer.
pub fn island_map(ui: &mut egui::Ui, islands: &[Island], selected: Option<(usize, usize)>) -> Option<(usize, usize)> {
    let width = ui.available_width();
    let (height, (tiles, labels)) = layout(islands, width);
    let (area, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let tile_of = |i: usize, t: usize| islands.get(i).and_then(|isl| isl.tiles.get(t));
    let squares: Vec<Sq> = tiles
        .iter()
        .filter_map(|&(i, t, r)| tile_of(i, t).map(|tile| Sq::new(r, tile.fill, num::u32_of_len(i))))
        .collect();
    let gap = {
        let total = islands.iter().map(|i| i.tiles.len()).sum();
        let (t, p) = grid(total);
        p - t
    };
    let opts = Opts {
        k: gap * 2.4,
        blend: 8.0,
        shadow: Some(Shadow { dx: 0.0, dy: 10.0, color: Color32::from_black_alpha(170), level: 0.25 }),
    };
    meta::paint(ui, area, &squares, &opts);
    let p = ui.painter();
    for (i, at) in labels {
        let title = islands.get(i).map_or_else(String::new, |isl| isl.title.to_uppercase());
        p.text(
            area.min + at.to_vec2() + Vec2::new(0.0, 6.0),
            egui::Align2::LEFT_TOP,
            format!("{}  {title}", coord(i, 0).chars().next().unwrap_or('A')),
            theme::T_2XS.font(),
            theme::SUB,
        );
    }
    let mut clicked = None;
    for (i, t, r) in tiles {
        let r = r.translate(area.min.to_vec2());
        let resp = ui.interact(r, ui.scope_id().with(("tile", i, t)), Sense::click());
        let hv = w::hover_t(ui, resp.id, resp.hovered());
        if selected == Some((i, t)) {
            ui.painter().rect_stroke(
                r.expand(3.0),
                0.0,
                egui::Stroke::new(2.0, theme::PRIMARY),
                egui::StrokeKind::Inside,
            );
        } else if hv > 0.01 {
            ui.painter().rect_stroke(
                r.expand(2.0),
                0.0,
                egui::Stroke::new(1.0, theme::TEXT.gamma_multiply(hv)),
                egui::StrokeKind::Inside,
            );
        }
        w::hand(ui, &resp);
        let tip = format!("{}  ·  {}", coord(i, t), tile_of(i, t).map_or("", |tile| tile.tip.as_str()));
        if resp.on_hover_text(tip).clicked() {
            clicked = Some((i, t));
        }
    }
    clicked
}

/// Une colonne de la bande des failles
#[derive(Clone, Debug)]
pub struct Bar {
    /// 0..1 : la hauteur
    pub value: f32,
    pub fill: Color32,
    /// Les colonnes d'un même groupe (un paquet) fusionnent
    pub group: u32,
    pub tip: String,
}

/// La bande : une colonne par faille, collée à ses voisines du même paquet. Renvoie la colonne
/// cliquée. `selected` est soulignée.
pub fn strip(ui: &mut egui::Ui, bars: &[Bar], height: f32, selected: Option<usize>) -> Option<usize> {
    let width = ui.available_width();
    let (area, _) = ui.allocate_exact_size(Vec2::new(width, height + 12.0), Sense::hover());
    if bars.is_empty() {
        return None;
    }
    let groups = bars.iter().zip(bars.iter().skip(1)).filter(|(a, b)| a.group != b.group).count();
    let (col, gap, group_gap) = (8.0f32, 2.0f32, 14.0f32);
    let need = num::f32_of(bars.len()) * (col + gap) + num::f32_of(groups) * (group_gap - gap);
    let s = (width / need).min(2.0);
    let (col, gap, group_gap) = ((col * s).max(2.0), (gap * s).max(1.0), (group_gap * s).max(6.0));
    let mut x = 0.0f32;
    let mut rects = Vec::with_capacity(bars.len());
    let mut prev: Option<u32> = None;
    for b in bars {
        if let Some(g) = prev {
            x += if g == b.group { gap } else { group_gap };
        }
        prev = Some(b.group);
        let h = (b.value.clamp(0.0, 1.0) * height).max(4.0).round();
        rects.push(Rect::from_min_size(egui::pos2(x.round(), height - h), Vec2::new(col.round(), h)));
        x += col;
    }
    let squares: Vec<Sq> = rects.iter().zip(bars).map(|(r, b)| Sq::new(*r, b.fill, b.group)).collect();
    meta::paint(ui, area, &squares, &Opts { k: (gap * 6.0).clamp(8.0, 20.0), blend: 28.0, shadow: None });
    theme::divide_h(ui.painter(), area.x_range(), area.top() + height + 0.5);
    let mut clicked = None;
    for (i, (r, bar)) in rects.iter().zip(bars).enumerate() {
        let hit =
            Rect::from_min_max(egui::pos2(r.left(), area.top()), egui::pos2(r.right() + gap, area.top() + height))
                .translate(Vec2::new(area.left(), 0.0));
        let resp = ui.interact(hit, ui.scope_id().with(("bar", i)), Sense::click());
        let on = selected == Some(i);
        if on || resp.hovered() {
            let y = area.top() + height + 5.0;
            ui.painter().rect_filled(
                Rect::from_min_size(egui::pos2(area.left() + r.left(), y), Vec2::new(r.width(), 3.0)),
                0.0,
                if on { theme::PRIMARY } else { theme::TEXT },
            );
        }
        w::hand(ui, &resp);
        if resp.on_hover_text(&bar.tip).clicked() {
            clicked = Some(i);
        }
    }
    clicked
}

/// Une part de la barre empilée
#[derive(Clone, Debug)]
pub struct Part {
    pub label: String,
    pub value: f32,
    pub fill: Color32,
}

/// La barre empilée : les parts côte à côte, de largeur proportionnelle, qui se fondent l'une dans
/// l'autre ; la piste du reste (jusqu'à `total`) en pierre. Libellés dessous.
pub fn stack(ui: &mut egui::Ui, parts: &[Part], total: f32, height: f32) {
    let width = ui.available_width();
    // Pas de place réservée aux libellés quand il n'y en a pas
    let below = if parts.iter().any(|p| !p.label.is_empty()) { 22.0 } else { 0.0 };
    let (area, _) = ui.allocate_exact_size(Vec2::new(width, height + below), Sense::hover());
    let sum: f32 = parts.iter().map(|p| p.value.max(0.0)).sum();
    let total = total.max(sum).max(1e-3);
    let mut x = 0.0;
    let mut squares = Vec::new();
    let mut labels = Vec::new();
    for p in parts.iter().filter(|p| p.value > 0.0) {
        let w = (p.value / total * width).round().max(3.0);
        squares.push(Sq::new(Rect::from_min_size(egui::pos2(x, 0.0), Vec2::new(w, height)), p.fill, 0));
        labels.push((x, w, p));
        x += w;
    }
    if x < width - 2.0 {
        squares.push(Sq::new(
            Rect::from_min_size(egui::pos2(x + 6.0, 0.0), Vec2::new(width - x - 6.0, height)),
            theme::TILE,
            1,
        ));
    }
    meta::paint(ui, area, &squares, &Opts { k: 18.0, blend: 28.0, shadow: None });
    let pt = ui.painter();
    for (x, w, p) in labels {
        let g = pt.layout_no_wrap(p.label.clone(), theme::T_MONO_XS.font(), theme::SUB);
        if g.size().x <= w + 2.0 {
            pt.galley(area.min + Vec2::new(x, height + 6.0), g, theme::SUB);
        }
    }
}

/// Un jour de la frise de l'historique
#[derive(Clone, Debug)]
pub struct Day {
    /// Failles traitées ce jour-là (la colonne monte, en vert)
    pub resolved: u32,
    /// Failles apparues (la colonne descend, à la couleur de la plus grave)
    pub new: u32,
    pub new_fill: Color32,
    pub tip: String,
}

/// La frise des jours de l'historique, comme celle du dashboard : une colonne par jour, les
/// traitées montent, les nouvelles descendent. Les deux colonnes d'un jour se touchent sur la
/// ligne de base et fusionnent ; deux jours restent séparés. Renvoie le jour cliqué ; `selected`
/// est souligné (outremer), le survol aussi (texte).
pub fn frieze(ui: &mut egui::Ui, days: &[Day], selected: Option<usize>, first: &str, last: &str) -> Option<usize> {
    let (up, down) = (76.0f32, 52.0f32);
    let width = ui.available_width();
    let (area, _) = ui.allocate_exact_size(Vec2::new(width, up + down + 30.0), Sense::hover());
    if days.is_empty() {
        return None;
    }
    let slot = width / num::f32_of(days.len());
    let col = (slot * 0.58).clamp(4.0, 20.0).round();
    let top = days.iter().map(|d| d.resolved.max(d.new)).max().unwrap_or(0).max(1);
    let mut squares = Vec::new();
    let mut xs = Vec::with_capacity(days.len());
    for (i, d) in days.iter().enumerate() {
        let x = (num::f32_of(i) * slot + (slot - col) / 2.0).round();
        xs.push(x);
        day_columns(&mut squares, d, (x, col), (up, down, top), num::u32_of_len(i));
    }
    let k = ((slot - col) * 0.9).clamp(6.0, 14.0);
    meta::paint(ui, area, &squares, &Opts { k, blend: 12.0, shadow: None });
    let p = ui.painter();
    let below = area.top() + up + down;
    let mut clicked = None;
    for (i, (d, x)) in days.iter().zip(&xs).enumerate() {
        let hit = Rect::from_min_size(
            egui::pos2(area.left() + num::f32_of(i) * slot, area.top()),
            Vec2::new(slot.ceil(), up + down + 8.0),
        );
        let resp = ui.interact(hit, ui.scope_id().with(("day", i)), Sense::click());
        let on = selected == Some(i);
        if on || resp.hovered() {
            p.rect_filled(
                Rect::from_min_size(egui::pos2(area.left() + x, below + 5.0), Vec2::new(col, 3.0)),
                0.0,
                if on { theme::PRIMARY } else { theme::TEXT },
            );
        }
        w::hand(ui, &resp);
        if resp.on_hover_text(&d.tip).clicked() {
            clicked = Some(i);
        }
    }
    let f = theme::T_AXIS.mono();
    let g = w::galley(ui, f, first, theme::SUB, f32::INFINITY);
    p.galley(egui::pos2(area.left(), below + 14.0), g, theme::SUB);
    let g = w::galley(ui, f, last, theme::SUB, f32::INFINITY);
    p.galley(egui::pos2(area.right() - g.size().x, below + 14.0), g, theme::SUB);
    clicked
}

/// Les deux colonnes d'un jour (`x`, de largeur `col`) : les traitées montent de la ligne de
/// base `up`, les nouvelles descendent (`down` au plus), à l'échelle de `top`
fn day_columns(squares: &mut Vec<Sq>, d: &Day, (x, col): (f32, f32), (up, down, top): (f32, f32, u32), g: u32) {
    let scale = |n: u32, room: f32| {
        if n > 0 { (room * num::f32_of_u32(n) / num::f32_of_u32(top)).round().max(6.0) } else { 0.0 }
    };
    let (hr, hn) = (scale(d.resolved, up), scale(d.new, down));
    if hr > 0.0 {
        squares.push(Sq::new(Rect::from_min_size(egui::pos2(x, up - hr), Vec2::new(col, hr)), theme::GREEN, g));
    }
    if hn > 0.0 {
        squares.push(Sq::new(Rect::from_min_size(egui::pos2(x, up), Vec2::new(col, hn)), d.new_fill, g));
    }
    if hr == 0.0 && hn == 0.0 {
        squares.push(Sq::new(Rect::from_min_size(egui::pos2(x, up - 1.0), Vec2::new(col, 2.0)), theme::TILE, g));
    }
}
