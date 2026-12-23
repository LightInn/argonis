//! Le bouton flottant, en bas à droite : un carré qui s'ouvre en actions nommées. Pendant
//! l'ouverture, les carrés se détachent les uns des autres comme des metasquares.

use eframe::egui::{self, Id, Pos2, Rect, Sense, TextureHandle, TextureOptions, Vec2};

use super::arm::Armed;
use super::widgets as w;
use super::{cell, icons, meta, motion, theme};
use crate::common::{num, text};
use crate::views::{Act, Intent};

const TRIGGER: f32 = 52.0;
const ACTION: f32 = 40.0;
const GAP: f32 = 10.0;
const STAGGER: f64 = 0.04;
const OPENING: f32 = 0.32;

#[derive(Default)]
pub struct FabState {
    open: bool,
    /// Heure de l'ouverture
    since: f64,
    armed: Armed,
}

impl FabState {
    pub const fn force_open(&mut self) {
        self.open = true;
    }
}

/// `corner` : le coin bas droit où se pose le bouton. Rend l'action cliquée.
pub fn show(ctx: &egui::Context, corner: Pos2, acts: &[Act], state: &mut FabState) -> Option<Intent> {
    let mut chosen = None;
    if acts.is_empty() {
        state.open = false;
        return None;
    }
    egui::Area::new(Id::unique("fab")).order(egui::Order::Foreground).fixed_pos(Pos2::ZERO).show(ctx, |ui| {
        let trigger = Rect::from_min_size(corner - Vec2::splat(TRIGGER), Vec2::splat(TRIGGER));
        let age = num::f32_of_f64(ctx.input(|i| i.time) - state.since);
        let places = places(trigger, acts.len(), state.open.then_some(age));
        if state.open {
            merge(ui, trigger, &places);
            let now = ctx.input(|i| i.time);
            for (i, (act, rect)) in acts.iter().zip(&places).enumerate() {
                let armed = state.armed.holds(act, now);
                if action(ui, (i, act, armed), *rect, age) {
                    chosen = pressed(ctx, act, &mut state.armed, now).or_else(|| chosen.take());
                }
            }
            if age < OPENING + 0.3 && motion::enabled() {
                ctx.request_repaint();
            }
        }
        if button(ui, trigger, state.open) {
            state.open = !state.open;
            state.since = ctx.input(|i| i.time);
        }
        if state.open && closes(ui, trigger, &places) {
            state.open = false;
        }
    });
    if chosen.is_some() {
        state.open = false;
    }
    chosen
}

/// Un clic sur une action : ce qu'elle demande, ou rien tant qu'elle n'est pas confirmée
fn pressed(ctx: &egui::Context, act: &Act, armed: &mut Armed, now: f64) -> Option<Intent> {
    if armed.press(act, now) {
        return Some(act.intent.clone());
    }
    ctx.request_repaint_after(std::time::Duration::from_secs(6));
    None
}

/// La place de chaque action, du déclencheur vers le haut ; `age` : depuis l'ouverture
fn places(trigger: Rect, n: usize, age: Option<f32>) -> Vec<Rect> {
    let Some(age) = age else { return Vec::new() };
    let home = trigger.center();
    (0..n)
        .map(|i| {
            let target = Pos2::new(home.x, trigger.top() - GAP - ACTION / 2.0 - num::f32_of(i) * (ACTION + GAP));
            let t = if motion::enabled() { (age - num::f32_of(i) * num::f32_of_f64(STAGGER)) / OPENING } else { 1.0 };
            let k = motion::spring(t);
            let size = ACTION * (0.4 + 0.6 * k);
            Rect::from_center_size(home + (target - home) * k, Vec2::splat(size))
        })
        .collect()
}

/// Les ponts entre les carrés : une image recalculée pendant le mouvement, réutilisée au repos
fn merge(ui: &egui::Ui, trigger: Rect, places: &[Rect]) {
    let area = places.iter().fold(trigger, |a, r| a.union(*r)).expand(6.0);
    let squares: Vec<meta::Sq> = places
        .iter()
        .chain([&trigger])
        .map(|r| meta::Sq::new(r.translate(-area.min.to_vec2()).shrink(1.0), theme::CARD_HI, 0))
        .collect();
    let opts = meta::Opts { k: 26.0, blend: 0.0, shadow: None };
    let scale = ui.ctx().pixels_per_point();
    let id = Id::unique("fab-texture");
    let key = squares.iter().fold(0.0_f32, |a, s| a + s.rect.min.x * 31.0 + s.rect.min.y + s.rect.width() * 7.0);
    let cached: Option<(f32, TextureHandle)> = ui.data(|d| d.get_temp(id));
    let texture = match cached {
        Some((k, t)) if (k - key).abs() < 0.01 => t,
        previous => {
            let image = meta::render(area.size(), &squares, &opts, scale);
            let texture = match previous {
                Some((_, mut t)) => {
                    t.set(image, TextureOptions::NEAREST);
                    t
                }
                None => ui.ctx().load_texture("fab", image, TextureOptions::NEAREST),
            };
            ui.data_mut(|d| d.insert_temp(id, (key, texture.clone())));
            texture
        }
    };
    let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
    ui.painter().image(texture.id(), area, uv, egui::Color32::WHITE);
}

/// Une action et son nom ; rend vrai au clic
fn action(ui: &egui::Ui, (i, act, armed): (usize, &Act, bool), rect: Rect, age: f32) -> bool {
    let resp = ui.interact(rect, Id::unique(("fab-act", i)), Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    ui.painter().rect_filled(rect, 0.0, theme::lerp(theme::CARD_HI, theme::HOVER_CTRL, hover));
    let tinted = if act.tone == crate::table::Tone::Neutral { theme::TEXT } else { cell::color(act.tone) };
    let ink = if armed { theme::ROSE } else { tinted };
    icons::paint(ui.painter(), act.icon, rect.shrink(rect.width() * 0.3), ink);
    let fade = if motion::enabled() { ((age - 0.1 - num::f32_of(i) * 0.04) / 0.15).clamp(0.0, 1.0) } else { 1.0 };
    let label = if armed { format!("Confirmer : {}", act.label) } else { act.label.clone() };
    let words = if armed { theme::ROSE } else { theme::TEXT };
    let name = w::galley(ui, theme::T_13.strong(), &text::line(&label), words, 360.0);
    let pill = Rect::from_min_size(
        Pos2::new(rect.left() - name.size().x - 30.0 + (1.0 - fade) * 8.0, rect.center().y - 15.0),
        Vec2::new(name.size().x + 20.0, 30.0),
    );
    let pill_resp = ui.interact(pill, Id::unique(("fab-name", i)), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(pill, theme::r(theme::R_MD), theme::POPUP.gamma_multiply(fade));
    let at = Pos2::new(pill.left() + 10.0, pill.center().y - name.size().y / 2.0);
    painter.galley_with_override_text_color(at, name, words.gamma_multiply(fade));
    w::hand(ui, &resp);
    w::hand(ui, &pill_resp);
    let clicked = resp.clicked() || pill_resp.clicked();
    if !act.consequence.is_empty() {
        resp.on_hover_text(text::line(&act.consequence).into_owned());
        pill_resp.on_hover_text(text::line(&act.consequence).into_owned());
    }
    clicked
}

/// Le carré principal : un plus qui tourne en croix
fn button(ui: &egui::Ui, rect: Rect, open: bool) -> bool {
    let resp = ui.interact(rect, Id::unique("fab-trigger"), Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    let turn = motion::ease(ui.ctx(), resp.id.with("turn"), if open { 1.0 } else { 0.0 }, motion::MOVE);
    let body = rect.shrink(if resp.is_pointer_button_down_on() { 2.0 } else { 0.0 });
    ui.painter().rect_filled(body, 0.0, theme::lerp(theme::TEXT, egui::Color32::WHITE, hover));
    let angle = turn * std::f32::consts::FRAC_PI_4;
    let arm = |a: f32| {
        let d = Vec2::new(a.cos(), a.sin()) * 9.0;
        ui.painter().line_segment([body.center() - d, body.center() + d], egui::Stroke::new(2.0, theme::ON_TEXT));
    };
    arm(angle);
    arm(angle + std::f32::consts::FRAC_PI_2);
    w::hand(ui, &resp);
    let clicked = resp.clicked();
    resp.on_hover_text(if open { "Fermer" } else { "Actions" });
    clicked
}

/// Échap, ou un clic ailleurs
fn closes(ui: &egui::Ui, trigger: Rect, places: &[Rect]) -> bool {
    let outside = ui.input(|i| {
        i.pointer.any_pressed()
            && i.pointer.interact_pos().is_some_and(|p| {
                !trigger.contains(p) && !places.iter().any(|r| r.expand2(Vec2::new(340.0, 2.0)).contains(p))
            })
    });
    outside || ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
}
