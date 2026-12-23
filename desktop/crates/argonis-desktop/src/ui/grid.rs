//! La grille : le seul tableau de l'application. Lignes de hauteur fixe et virtualisées (seules
//! les visibles sont dessinées), en-tête et colonnes épinglées qui restent en place, tri au clic
//! (maj pour plusieurs), largeurs et ordre à la souris, curseur au clavier, sélection multiple
//! quand le schéma la permet.
//!
//! Le squelette de chargement passe par la même disposition : mêmes colonnes, mêmes hauteurs,
//! mêmes places ; l'arrivée des données ne déplace rien.

use std::collections::BTreeSet;

use eframe::egui::{self, Color32, Id, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};

use super::icons::{self, Icon};
use super::{cell, theme};
use crate::common::num;
use crate::table::layout::{Placed, Prefs};
use crate::table::query::Query;
use crate::table::{Rows, Schema};

pub const HEADER_H: f32 = 34.0;
/// La place laissée sous la dernière ligne : elle défile au-dessus du bouton flottant
const TAIL: f32 = 72.0;
/// La colonne de sélection, à gauche
const GUTTER_W: f32 = 36.0;

/// Ce que la grille garde d'une image à l'autre
#[derive(Default)]
pub struct GridState {
    /// Identité de la ligne sous le curseur clavier
    pub cursor: Option<u64>,
    pub selected: BTreeSet<u64>,
    /// Ligne ouverte dans le panneau de détail
    pub open: Option<u64>,
    /// Le curseur vient de bouger au clavier : l'amener à l'écran
    reveal_cursor: bool,
}

/// Ce que la personne vient de faire
#[derive(Default)]
pub struct Output {
    /// Ouvrir le détail de cette ligne (rang dans les données)
    pub open: Option<usize>,
    /// La disposition a changé : à enregistrer
    pub layout_changed: bool,
    pub query_changed: bool,
}

/// Une grille à dessiner
pub struct Grid<'a> {
    pub schema: &'static Schema,
    pub rows: &'a dyn Rows,
    /// Les rangs à montrer, dans l'ordre
    pub order: &'a [u32],
}

/// Les places d'une image
struct Frame {
    /// Coin du contenu à l'écran
    origin: Pos2,
    /// La fenêtre visible, à l'écran
    view: Rect,
    columns: Vec<Placed>,
    /// La largeur de la colonne de sélection, nulle quand rien ne se coche
    gutter_w: f32,
    pinned_w: f32,
    row_h: f32,
}

impl Frame {
    /// La cellule de la colonne `c` pour la ligne dont le haut est à `top`
    fn cell(&self, c: &Placed, top: f32, h: f32) -> Rect {
        let x = if c.pinned {
            self.view.left() + self.gutter_w + c.x
        } else {
            self.origin.x + self.gutter_w + self.pinned_w + c.x
        };
        Rect::from_min_size(Pos2::new(x, top), Vec2::new(c.width, h))
    }

    fn row_top(&self, at: usize) -> f32 {
        self.origin.y + HEADER_H + num::f32_of(at) * self.row_h
    }
}

/// La disposition des colonnes dans `width` points, et la largeur totale du contenu
fn arrange(schema: &Schema, prefs: &Prefs, width: f32) -> (Vec<Placed>, f32, f32) {
    let columns = prefs.place(schema, width - gutter_w(schema));
    let pinned_w: f32 = columns.iter().filter(|c| c.pinned).map(|c| c.width).sum();
    let total: f32 = columns.iter().map(|c| c.width).sum::<f32>() + gutter_w(schema);
    (columns, pinned_w, total)
}

const fn gutter_w(schema: &Schema) -> f32 {
    if schema.selectable { GUTTER_W } else { 0.0 }
}

impl Grid<'_> {
    pub fn show(&self, ui: &mut egui::Ui, state: &mut GridState, prefs: &mut Prefs, query: &mut Query) -> Output {
        let mut out = Output::default();
        keyboard(ui, self, state, &mut out);
        let area = ui.available_rect_before_wrap();
        let (columns, pinned_w, total_w) = arrange(self.schema, prefs, area.width());
        let row_h = self.schema.row_height;
        let total_h = HEADER_H + num::f32_of(self.order.len()) * row_h;
        egui::ScrollArea::both().id_salt(("grid", self.schema.id)).auto_shrink(false).show_viewport(ui, |ui, view| {
            let origin = ui.max_rect().min;
            ui.allocate_space(Vec2::new(total_w.max(view.width()), total_h + TAIL));
            let frame = Frame {
                origin,
                view: Rect::from_min_size(origin + view.min.to_vec2(), view.size()),
                columns,
                gutter_w: gutter_w(self.schema),
                pinned_w,
                row_h,
            };
            let first = num::usize_of((view.min.y - HEADER_H).max(0.0) / row_h);
            let last = (num::usize_of(view.max.y / row_h) + 1).min(self.order.len());
            for at in first..last {
                self.row(ui, &frame, at, (state, &mut out));
            }
            header(ui, self, &frame, (state, prefs, query), &mut out);
            if std::mem::take(&mut state.reveal_cursor)
                && let Some(at) = self.position(state.cursor)
            {
                let top = frame.row_top(at);
                let target = Rect::from_x_y_ranges(frame.view.x_range(), top - HEADER_H..=top + row_h);
                ui.scroll_to_rect(target, None);
            }
        });
        out
    }

    /// Le rang affiché de la ligne d'identité `key`
    fn position(&self, key: Option<u64>) -> Option<usize> {
        let key = key?;
        self.order.iter().position(|&r| self.rows.key(r as usize) == key)
    }

    fn row(&self, ui: &egui::Ui, frame: &Frame, at: usize, (state, out): (&mut GridState, &mut Output)) {
        let Some(&data) = self.order.get(at) else { return };
        let data = data as usize;
        let key = self.rows.key(data);
        let top = frame.row_top(at);
        let rect = Rect::from_min_size(Pos2::new(frame.view.left(), top), Vec2::new(frame.view.width(), frame.row_h));
        let resp = ui.interact(rect, Id::unique(("row", self.schema.id, key)), Sense::click());
        let selected = state.selected.contains(&key);
        let fill = row_fill((state.open == Some(key), selected), resp.hovered());
        if let Some(fill) = fill {
            ui.painter().rect_filled(rect, 0.0, fill);
        }
        for c in frame.columns.iter().filter(|c| !c.pinned) {
            self.cell(ui, frame.cell(c, top, frame.row_h), c, data);
        }
        self.pinned_cells(ui, frame, (top, data), fill);
        let check = self.schema.selectable.then(|| self.checkbox(ui, frame, (top, key), (selected, fill, &resp)));
        ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, theme::BORDER));
        if !self.schema.selectable {
            // Rien à cocher ni à basculer : le chevron dit que la ligne s'ouvre
            let at = Pos2::new(rect.right() - 8.0, rect.center().y);
            let ink = if resp.hovered() { theme::TEXT } else { theme::MUTED };
            icons::paint(ui.painter(), Icon::ChevronRight, Rect::from_center_size(at, Vec2::splat(10.0)), ink);
        }
        if state.open == Some(key) {
            let bar = Rect::from_min_size(rect.min, Vec2::new(3.0, rect.height()));
            ui.painter().rect_filled(bar, 0.0, theme::PRIMARY);
        }
        if state.cursor == Some(key) {
            let ring = Stroke::new(1.0, theme::PRIMARY.gamma_multiply(0.7));
            ui.painter().rect_stroke(rect.shrink(0.5), 0.0, ring, StrokeKind::Inside);
        }
        if check.as_ref().is_some_and(egui::Response::clicked) {
            self.select(ui, at, state);
        } else if resp.clicked() {
            self.click(ui, (at, data), state, out);
        }
        if resp.hovered() || check.is_some_and(|c| c.hovered()) {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
    }

    /// La case d'une ligne, dans sa colonne à gauche
    fn checkbox(
        &self,
        ui: &egui::Ui,
        frame: &Frame,
        (top, key): (f32, u64),
        (selected, fill, row): (bool, Option<Color32>, &egui::Response),
    ) -> egui::Response {
        let gutter = Rect::from_min_size(Pos2::new(frame.view.left(), top), Vec2::new(frame.gutter_w, frame.row_h));
        ui.painter().rect_filled(gutter, 0.0, fill.unwrap_or(theme::BG));
        let check = ui.interact(gutter, Id::unique(("check", self.schema.id, key)), Sense::click());
        cell::checkbox(ui, gutter.center(), selected, check.hovered() || row.hovered());
        check
    }

    fn pinned_cells(&self, ui: &egui::Ui, frame: &Frame, (top, data): (f32, usize), fill: Option<Color32>) {
        if frame.pinned_w <= 0.0 {
            return;
        }
        let left = frame.view.left() + frame.gutter_w;
        let back = Rect::from_min_size(Pos2::new(left, top), Vec2::new(frame.pinned_w, frame.row_h));
        ui.painter().rect_filled(back, 0.0, theme::BG);
        if let Some(fill) = fill {
            ui.painter().rect_filled(back, 0.0, fill);
        }
        for c in frame.columns.iter().filter(|c| c.pinned) {
            self.cell(ui, frame.cell(c, top, frame.row_h), c, data);
        }
        ui.painter().vline(back.right(), back.y_range(), Stroke::new(1.0, theme::BORDER_HI));
    }

    fn cell(&self, ui: &egui::Ui, rect: Rect, c: &Placed, data: usize) {
        if !ui.is_rect_visible(rect) {
            return;
        }
        let Some(column) = self.schema.columns.get(c.column) else { return };
        cell::paint(ui, rect, &self.rows.cell(data, column.field));
    }

    /// Un clic ouvre la ligne ; là où l'on coche, maj étend la sélection et ctrl l'ajoute
    fn click(&self, ui: &egui::Ui, (at, data): (usize, usize), state: &mut GridState, out: &mut Output) {
        let modifiers = ui.input(|i| i.modifiers);
        if self.schema.selectable && (modifiers.command || modifiers.shift) {
            self.select(ui, at, state);
            return;
        }
        let key = self.rows.key(data);
        state.cursor = Some(key);
        state.open = Some(key);
        out.open = Some(data);
    }

    fn select(&self, ui: &egui::Ui, at: usize, state: &mut GridState) {
        let Some(&data) = self.order.get(at) else { return };
        let key = self.rows.key(data as usize);
        let anchor = self.position(state.cursor);
        if ui.input(|i| i.modifiers.shift)
            && let Some(from) = anchor
        {
            let (a, b) = (from.min(at), from.max(at));
            state.selected.extend(self.order.iter().skip(a).take(b - a + 1).map(|&r| self.rows.key(r as usize)));
        } else if !state.selected.remove(&key) {
            state.selected.insert(key);
        }
        state.cursor = Some(key);
    }
}

fn row_fill((open, selected): (bool, bool), hovered: bool) -> Option<Color32> {
    if open || selected {
        Some(theme::tint(theme::PRIMARY, if open { 0.14 } else { 0.10 }))
    } else {
        hovered.then_some(theme::HOVER_ROW)
    }
}

/// ↑ ↓ (ou j k) déplacent le curseur, Entrée ouvre, Échap ferme le détail ; là où l'on coche,
/// Espace sélectionne, Ctrl+A prend tout et Échap vide ensuite la sélection
fn keyboard(ui: &egui::Ui, grid: &Grid<'_>, state: &mut GridState, out: &mut Output) {
    if ui.ctx().egui_wants_keyboard_input() || egui::Popup::is_any_open(ui.ctx()) || grid.order.is_empty() {
        return;
    }
    let pressed = |k: egui::Key| ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, k));
    let at = grid.position(state.cursor);
    let last = grid.order.len() - 1;
    let down = pressed(egui::Key::ArrowDown) || pressed(egui::Key::J);
    let up = pressed(egui::Key::ArrowUp) || pressed(egui::Key::K);
    let next = if down {
        Some(at.map_or(0, |a| (a + 1).min(last)))
    } else if up {
        Some(at.map_or(0, |a| a.saturating_sub(1)))
    } else if pressed(egui::Key::Home) {
        Some(0)
    } else if pressed(egui::Key::End) {
        Some(last)
    } else {
        None
    };
    if let Some(next) = next {
        move_to(grid, next, state, out);
    }
    let data = grid.position(state.cursor).and_then(|a| grid.order.get(a)).map(|&r| r as usize);
    if let Some(data) = data {
        let key = grid.rows.key(data);
        if pressed(egui::Key::Enter) {
            state.open = Some(key);
            out.open = Some(data);
        }
        if grid.schema.selectable && pressed(egui::Key::Space) && !state.selected.remove(&key) {
            state.selected.insert(key);
        }
    }
    if grid.schema.selectable && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::A)) {
        state.selected = grid.order.iter().map(|&r| grid.rows.key(r as usize)).collect();
    }
}

/// Le curseur va à la ligne `next` ; le détail ouvert le suit
fn move_to(grid: &Grid<'_>, next: usize, state: &mut GridState, out: &mut Output) {
    let Some(&data) = grid.order.get(next) else { return };
    let key = grid.rows.key(data as usize);
    state.cursor = Some(key);
    state.reveal_cursor = true;
    if state.open.is_some() {
        state.open = Some(key);
        out.open = Some(data as usize);
    }
}

/// L'en-tête, posé en haut de la fenêtre visible, par-dessus les lignes
fn header(
    ui: &egui::Ui,
    grid: &Grid<'_>,
    frame: &Frame,
    (state, prefs, query): (&mut GridState, &mut Prefs, &mut Query),
    out: &mut Output,
) {
    let top = frame.view.top();
    let bar = Rect::from_min_size(Pos2::new(frame.view.left(), top), Vec2::new(frame.view.width(), HEADER_H));
    ui.painter().rect_filled(bar, 0.0, theme::BG);
    for c in frame.columns.iter().filter(|c| !c.pinned) {
        header_cell(ui, grid.schema, (frame, c), (prefs, query), out);
    }
    if frame.pinned_w > 0.0 {
        let back = Rect::from_min_size(bar.min + Vec2::new(frame.gutter_w, 0.0), Vec2::new(frame.pinned_w, HEADER_H));
        ui.painter().rect_filled(back, 0.0, theme::BG);
    }
    for c in frame.columns.iter().filter(|c| c.pinned) {
        header_cell(ui, grid.schema, (frame, c), (prefs, query), out);
    }
    if grid.schema.selectable {
        check_all(ui, grid, (bar, frame.gutter_w), state);
    }
    ui.painter().hline(bar.x_range(), bar.bottom() - 0.5, Stroke::new(1.0, theme::BORDER_HI));
}

/// La case de l'en-tête : tout cocher, ou tout décocher
fn check_all(ui: &egui::Ui, grid: &Grid<'_>, (bar, width): (Rect, f32), state: &mut GridState) {
    let gutter = Rect::from_min_size(bar.min, Vec2::new(width, HEADER_H));
    ui.painter().rect_filled(gutter, 0.0, theme::BG);
    let all = ui.interact(gutter, Id::unique(("check-all", grid.schema.id)), Sense::click());
    let full = !grid.order.is_empty() && state.selected.len() >= grid.order.len();
    cell::checkbox(ui, gutter.center(), full, all.hovered());
    if all.on_hover_text("Tout sélectionner (Ctrl A)").clicked() {
        if full {
            state.selected.clear();
        } else {
            state.selected = grid.order.iter().map(|&r| grid.rows.key(r as usize)).collect();
        }
    }
}

fn header_cell(
    ui: &egui::Ui,
    schema: &'static Schema,
    (frame, c): (&Frame, &Placed),
    (prefs, query): (&mut Prefs, &mut Query),
    out: &mut Output,
) {
    let rect = frame.cell(c, frame.view.top(), HEADER_H);
    let Some(field) = schema.columns.get(c.column).and_then(|col| schema.fields.get(col.field)) else { return };
    let resp = ui.interact(rect, Id::unique(("head", schema.id, field.id)), Sense::click_and_drag());
    let sorted = query.sort_of(field.id);
    let ink = if resp.hovered() || sorted.is_some() { theme::TEXT } else { theme::SUB };
    if resp.hovered() {
        ui.painter().rect_filled(rect.shrink2(Vec2::new(2.0, 4.0)), theme::r(theme::R_SM), theme::HOVER_CTRL);
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    cell::header_label(ui, rect, field.label, ink, sorted.map(|(rank, desc)| (rank, desc, query.sort.len() > 1)));
    drag_column(ui, schema, (frame, c), (&resp, prefs), out);
    if resp.clicked() {
        let add = ui.input(|i| i.modifiers.shift);
        query.toggle_sort(field.id, add);
        out.query_changed = true;
    }
    header_menu(&resp, schema, c, (prefs, query), out);
    resize_handle(ui, rect, field.id, prefs, out);
}

/// Glisser un en-tête déplace sa colonne : un trait montre où elle se posera
fn drag_column(
    ui: &egui::Ui,
    schema: &'static Schema,
    (frame, c): (&Frame, &Placed),
    (resp, prefs): (&egui::Response, &mut Prefs),
    out: &mut Output,
) {
    if !(resp.dragged() || resp.drag_stopped()) {
        return;
    }
    let Some(at) = ui.ctx().pointer_interact_pos() else { return };
    // La première colonne dont le milieu est à droite du pointeur
    let before = frame
        .columns
        .iter()
        .filter(|o| o.pinned == c.pinned && o.column != c.column)
        .find(|o| frame.cell(o, frame.view.top(), HEADER_H).center().x > at.x);
    let x = before.map_or_else(
        || {
            frame
                .columns
                .iter()
                .filter(|o| o.pinned == c.pinned)
                .map(|o| frame.cell(o, 0.0, 1.0).right())
                .fold(0.0, f32::max)
        },
        |o| frame.cell(o, 0.0, 1.0).left(),
    );
    if resp.drag_stopped() {
        prefs.move_before(schema, c.column, before.map(|o| o.column));
        out.layout_changed = true;
    } else {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
        ui.painter().vline(x, frame.view.y_range(), Stroke::new(2.0, theme::PRIMARY));
    }
}

/// La poignée au bord droit d'un en-tête
fn resize_handle(ui: &egui::Ui, rect: Rect, id: &'static str, prefs: &mut Prefs, out: &mut Output) {
    let zone = Rect::from_x_y_ranges(rect.right() - 6.0..=rect.right() + 2.0, rect.y_range());
    let resp = ui.interact(zone, Id::unique(("resize", id)), Sense::click_and_drag());
    let active = resp.hovered() || resp.dragged();
    if active {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeColumn);
    }
    let color = if active { theme::PRIMARY } else { theme::BORDER };
    ui.painter().vline(
        rect.right() - 1.0,
        rect.y_range().shrink(9.0),
        Stroke::new(if active { 2.0 } else { 1.0 }, color),
    );
    if resp.drag_started() {
        ui.data_mut(|d| d.insert_temp(resp.id, rect.width()));
    }
    if resp.dragged()
        && let Some(start) = ui.data(|d| d.get_temp::<f32>(resp.id))
        && let (Some(now), Some(origin)) = ui.input(|i| (i.pointer.latest_pos(), i.pointer.press_origin()))
    {
        prefs.set_width(id, start + now.x - origin.x);
    }
    if resp.drag_stopped() {
        out.layout_changed = true;
    }
    if resp.double_clicked() {
        prefs.widths.remove(id);
        out.layout_changed = true;
    }
}

/// Clic droit sur un en-tête : trier, épingler, masquer, rendre sa largeur
fn header_menu(
    resp: &egui::Response,
    schema: &'static Schema,
    c: &Placed,
    (prefs, query): (&mut Prefs, &mut Query),
    out: &mut Output,
) {
    let Some(field) = schema.columns.get(c.column).and_then(|col| schema.fields.get(col.field)) else { return };
    egui::Popup::context_menu(resp).show(|ui| {
        ui.set_min_width(200.0);
        for (label, desc) in [("Trier croissant", false), ("Trier décroissant", true)] {
            if ui.button(label).clicked() {
                query.sort = vec![crate::table::query::SortKey { field: field.id.to_owned(), desc }];
                out.query_changed = true;
                ui.close();
            }
        }
        ui.separator();
        let pin = if prefs.is_pinned(field.id) { "Désépingler" } else { "Épingler à gauche" };
        if ui.button(pin).clicked() {
            prefs.toggle_pinned(field.id);
            out.layout_changed = true;
            ui.close();
        }
        if ui.button("Masquer la colonne").clicked() {
            prefs.set_hidden(field.id, true);
            out.layout_changed = true;
            ui.close();
        }
        if ui.button("Largeur par défaut").clicked() {
            prefs.widths.remove(field.id);
            out.layout_changed = true;
            ui.close();
        }
        ui.separator();
        columns_menu(ui, schema, prefs, out);
    });
}

/// Les colonnes à montrer, cochées
pub fn columns_menu(ui: &mut egui::Ui, schema: &Schema, prefs: &mut Prefs, out: &mut Output) {
    for i in prefs.ordered(schema) {
        let Some(field) = schema.columns.get(i).and_then(|c| schema.fields.get(c.field)) else { continue };
        let mut shown = !prefs.is_hidden(schema, i);
        if ui.checkbox(&mut shown, field.label).changed() {
            prefs.set_hidden(field.id, !shown);
            out.layout_changed = true;
        }
    }
    if ui.button("Disposition d'origine").clicked() {
        let presets = std::mem::take(&mut prefs.presets);
        *prefs = Prefs { presets, ..Prefs::default() };
        out.layout_changed = true;
        ui.close();
    }
}

/// Le squelette : le même en-tête, des lignes de la même hauteur, une barre à la place et à la
/// taille de chaque cellule
pub fn skeleton(ui: &mut egui::Ui, schema: &'static Schema, prefs: &Prefs) {
    let area = ui.available_rect_before_wrap();
    let (columns, pinned_w, _) = arrange(schema, prefs, area.width());
    let gutter_w = gutter_w(schema);
    let frame = Frame { origin: area.min, view: area, columns, gutter_w, pinned_w, row_h: schema.row_height };
    let painter = ui.painter().with_clip_rect(area);
    let phase = super::motion::cycle(ui.ctx(), super::motion::SHIMMER);
    let count = num::usize_of(((area.height() - HEADER_H) / schema.row_height).ceil()).max(1);
    for at in 0..count {
        let top = frame.row_top(at);
        for c in &frame.columns {
            let Some(column) = schema.columns.get(c.column) else { continue };
            let rect = frame.cell(c, top, frame.row_h);
            cell::skeleton(
                &painter,
                rect,
                column.shape,
                (at, phase.map(|p| area.left() + p * (area.width() + 240.0) - 120.0)),
            );
        }
        painter.hline(area.x_range(), top + frame.row_h - 0.5, Stroke::new(1.0, theme::BORDER));
    }
    for c in &frame.columns {
        let Some(field) = schema.columns.get(c.column).and_then(|col| schema.fields.get(col.field)) else { continue };
        cell::header_label(ui, frame.cell(c, area.top(), HEADER_H), field.label, theme::SUB, None);
    }
    painter.hline(area.x_range(), area.top() + HEADER_H - 0.5, Stroke::new(1.0, theme::BORDER_HI));
    ui.allocate_rect(area, Sense::hover());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{Cell, Value};
    use crate::views::ViewId;

    struct Two;

    impl Rows for Two {
        fn len(&self) -> usize {
            2
        }

        fn value(&self, _: usize, _: usize) -> Value<'_> {
            Value::Empty
        }

        fn cell(&self, _: usize, _: usize) -> Cell<'_> {
            Cell::Empty
        }

        fn key(&self, row: usize) -> u64 {
            row as u64 + 1
        }
    }

    /// Un clic avec `modifiers` au début de la deuxième ligne (là où se trouve la case quand il
    /// y en a une, puis en son milieu), ou les touches `keys` : ce que la grille en garde
    fn after(view: ViewId, modifiers: egui::Modifiers, x: Option<f32>, keys: &[egui::Key]) -> GridState {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let schema = view.schema();
        let grid = Grid { schema, rows: &Two, order: &[0, 1] };
        let (mut state, mut prefs, mut query) = (GridState::default(), Prefs::default(), Query::default());
        let mut frame = |events: Vec<egui::Event>| {
            let screen_rect = Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 600.0)));
            let input = egui::RawInput { screen_rect, events, ..Default::default() };
            let mut done = ctx.run_ui(input, |ui| {
                grid.show(ui, &mut state, &mut prefs, &mut query);
            });
            done.textures_delta.clear();
        };
        frame(vec![egui::Event::ModifiersChanged(modifiers)]);
        if let Some(x) = x {
            let pos = Pos2::new(x, HEADER_H + schema.row_height * 1.5);
            let button = egui::PointerButton::Primary;
            frame(vec![egui::Event::PointerMoved(pos)]);
            frame(vec![egui::Event::PointerButton { pos, button, pressed: true, modifiers }]);
            frame(vec![egui::Event::PointerButton { pos, button, pressed: false, modifiers }]);
        }
        for &key in keys {
            frame(vec![egui::Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers }]);
        }
        state
    }

    #[test]
    fn in_settings_every_click_opens_and_nothing_gets_selected() {
        let none = egui::Modifiers::NONE;
        for modifiers in [none, egui::Modifiers::COMMAND, egui::Modifiers::SHIFT] {
            for x in [10.0, 400.0] {
                let s = after(ViewId::Settings, modifiers, Some(x), &[]);
                assert_eq!((s.open, s.selected.len()), (Some(2), 0), "{modifiers:?} à {x}");
            }
        }
        let s = after(ViewId::Settings, none, None, &[egui::Key::ArrowDown, egui::Key::Space, egui::Key::Enter]);
        assert_eq!((s.open, s.selected.len()), (Some(1), 0));
        assert!(after(ViewId::Settings, egui::Modifiers::COMMAND, None, &[egui::Key::A]).selected.is_empty());
    }

    #[test]
    fn elsewhere_the_selection_stays() {
        let none = egui::Modifiers::NONE;
        let ticked = after(ViewId::Findings, none, Some(10.0), &[]);
        assert_eq!((ticked.open, ticked.selected.len()), (None, 1));
        assert_eq!(after(ViewId::Findings, none, Some(400.0), &[]).open, Some(2));
        assert_eq!(after(ViewId::Findings, egui::Modifiers::COMMAND, None, &[egui::Key::A]).selected.len(), 2);
    }
}
