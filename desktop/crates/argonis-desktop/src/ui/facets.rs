//! Les tuiles au-dessus d'un tableau : un chiffre ou un état chacune, et un clic filtre. Leurs
//! carrés fusionnent quand la tuile est prise : la marque des metasquares.

use eframe::egui::{self, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};

use super::arm::Armed;
use super::widgets as w;
use super::{cell, meta, theme};
use crate::common::text;
use crate::table::filter::Rule;
use crate::views::{Act, Facet, Intent};

pub const HEIGHT: f32 = 64.0;
const WIDTH: f32 = 188.0;

pub enum Click {
    /// Ajouter ou retirer la règle de la tuile
    Toggle(Rule),
    Run(Intent),
}

/// `on` dit si la règle d'une tuile est déjà dans le filtre
pub fn show(ui: &mut egui::Ui, facets: &[Facet], on: &dyn Fn(&Rule) -> bool, armed: &mut Armed) -> Option<Click> {
    let mut out = None;
    let height = HEIGHT + if facets.iter().any(|f| f.act.is_some()) { 36.0 } else { 0.0 };
    egui::ScrollArea::horizontal().id_salt("facets").max_height(height + 4.0).show(ui, |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = theme::S3;
            for (i, facet) in facets.iter().enumerate() {
                let selected = facet.rule.as_ref().is_some_and(on);
                if let Some(click) = column(ui, facet, (i, selected), armed) {
                    out = Some(click);
                }
            }
        });
    });
    out
}

/// Une tuile et, dessous, son bouton
fn column(ui: &mut egui::Ui, facet: &Facet, (i, selected): (usize, bool), armed: &mut Armed) -> Option<Click> {
    let mut out = None;
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = theme::S1;
        if tile(ui, facet, (i, selected))
            && let Some(rule) = &facet.rule
        {
            out = Some(Click::Toggle(rule.clone()));
        }
        if let Some(act) = &facet.act
            && act_of(ui, act, armed)
        {
            out = Some(Click::Run(act.intent.clone()));
        }
    });
    out
}

/// Le bouton d'une tuile ; rend vrai quand il est demandé (au second clic s'il se confirme)
fn act_of(ui: &mut egui::Ui, act: &Act, armed: &mut Armed) -> bool {
    let now = ui.input(|inp| inp.time);
    let resp = super::sheet::act_button(ui, act, (false, armed.holds(act, now)), true)
        .on_hover_text(text::line(&act.consequence).into_owned());
    if !resp.clicked() {
        return false;
    }
    let goes = armed.press(act, now);
    if !goes {
        ui.ctx().request_repaint_after(std::time::Duration::from_secs(6));
    }
    goes
}

/// Une tuile ; rend vrai au clic
fn tile(ui: &mut egui::Ui, facet: &Facet, (i, selected): (usize, bool)) -> bool {
    let sense = if facet.rule.is_some() { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(WIDTH, HEIGHT), sense);
    let hover = w::hover_t(ui, resp.id.with(i), resp.hovered());
    let fill = theme::lerp(theme::PANEL, theme::CARD_HI, hover);
    ui.painter().rect_filled(rect, 0.0, fill);
    let edge = if selected { theme::PRIMARY } else { theme::BORDER };
    ui.painter().rect_stroke(rect, 0.0, Stroke::new(1.0, edge), StrokeKind::Inside);
    let ink = cell::color(facet.tone);
    mark(ui, Rect::from_min_size(rect.min + Vec2::new(10.0, 10.0), Vec2::new(30.0, 44.0)), ink, selected);
    let x = rect.left() + 46.0;
    let room = rect.right() - x - 8.0;
    let label = w::galley(ui, theme::T_XS, &text::line(&facet.label), theme::SUB, room);
    ui.painter().galley(Pos2::new(x, rect.top() + 12.0), label, theme::SUB);
    let value = w::galley(ui, theme::T_13.strong(), &text::line(&facet.value), ink, room);
    ui.painter().galley(Pos2::new(x, rect.top() + 34.0), value, ink);
    if facet.rule.is_some() {
        w::hand(ui, &resp);
    }
    let clicked = resp.clicked();
    if !facet.hint.is_empty() {
        resp.on_hover_text(text::clean(&facet.hint).into_owned());
    }
    clicked
}

/// Le carré d'état ; la tuile prise en a deux, qui fusionnent
fn mark(ui: &egui::Ui, area: Rect, ink: egui::Color32, selected: bool) {
    let square =
        |x: f32, y: f32, side: f32| meta::Sq::new(Rect::from_min_size(Pos2::new(x, y), Vec2::splat(side)), ink, 0);
    let mut squares = vec![square(0.0, 4.0, 14.0)];
    if selected {
        squares.push(square(12.0, 24.0, 10.0));
    }
    meta::paint(ui, area, &squares, &meta::Opts { k: 18.0, blend: 0.0, shadow: None });
}
