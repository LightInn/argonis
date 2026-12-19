//! Toasts et confirmation en place.

use super::{ButtonKind, Color32, Icon, Sense, Vec2, button, egui, motion, stroke, theme};
use crate::common::num;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Warn,
    Error,
}

impl ToastKind {
    const fn color(self) -> Color32 {
        match self {
            Self::Info => theme::BLUE,
            Self::Success => theme::PRIMARY,
            Self::Warn => theme::GOLD,
            Self::Error => theme::ROSE,
        }
    }
}

/// Un message court en bas à droite.
#[derive(Clone, Debug)]
pub struct Toast {
    pub text: String,
    pub kind: ToastKind,
    /// `ctx.input(|i| i.time)` à sa création ; None : pas encore posé
    pub born: Option<f64>,
}

impl Toast {
    pub fn new(kind: ToastKind, text: impl Into<String>) -> Self {
        Self { text: text.into(), kind, born: None }
    }
}

const IN: f32 = 0.18;
const OUT: f32 = 0.20;

/// Dessine la pile de toasts à 24 px du coin bas droit (monte en 0.18 s, reste, repart en 0.2 s)
/// et retire ceux qui sont finis. Un toast d'erreur reste plus longtemps.
pub fn toasts(ctx: &egui::Context, list: &mut Vec<Toast>) {
    let now = ctx.input(|i| i.time);
    for t in list.iter_mut() {
        t.born.get_or_insert(now);
    }
    list.retain(|t| {
        let hold = if t.kind == ToastKind::Error { 8.0 } else { 3.2 };
        num::f32_of_f64(now - t.born.unwrap_or(now)) < IN + hold + OUT
    });
    if list.is_empty() {
        return;
    }
    let mut dismiss = None;
    egui::Area::new(egui::Id::unique("argonis_toasts"))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-theme::S5, -theme::S5))
        .show(ctx, |ui| {
            ui.spacing_mut().item_spacing.y = theme::S2;
            for (i, t) in list.iter().enumerate().rev() {
                let age = num::f32_of_f64(now - t.born.unwrap_or(now));
                let hold = if t.kind == ToastKind::Error { 8.0 } else { 3.2 };
                let k = toast_opacity(age, hold);
                ctx.request_repaint_after(std::time::Duration::from_millis(if k < 1.0 { 16 } else { 250 }));
                if toast(ui, (i, t), k) {
                    dismiss = Some(i);
                }
            }
        });
    if let Some(i) = dismiss {
        list.remove(i);
    }
}

/// L'opacité d'un avis d'âge `age` : il entre, reste `hold` secondes, puis s'efface
fn toast_opacity(age: f32, hold: f32) -> f32 {
    if !motion::enabled() || (IN..IN + hold).contains(&age) {
        1.0
    } else if age < IN {
        egui::emath::easing::cubic_out(age / IN)
    } else {
        1.0 - egui::emath::easing::quadratic_in((age - IN - hold) / OUT)
    }
}

/// Un avis, à l'opacité `k` ; rend vrai s'il a été cliqué (pour le fermer)
fn toast(ui: &mut egui::Ui, (i, t): (usize, &Toast), k: f32) -> bool {
    ui.scope(|ui| {
        ui.set_opacity(k);
        let ink = t.kind.color();
        let frame = egui::Frame::new()
            .fill(theme::POPUP)
            .stroke(stroke(theme::lerp(theme::BORDER_HI, ink, 0.5)))
            .corner_radius(theme::r(theme::R_MD))
            .shadow(theme::SHADOW_LG)
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_max_width(420.0);
                ui.horizontal(|ui| {
                    let (dot, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                    ui.painter().circle_filled(dot.center(), 9.0, ink.gamma_multiply(0.16));
                    let icon = if t.kind == ToastKind::Success { Icon::Check } else { Icon::Warning };
                    super::super::icons::paint(ui.painter(), icon, dot.shrink(3.5), ink);
                    ui.add(egui::Label::new(theme::T_13.rich(&t.text, theme::TEXT)).wrap());
                });
            });
        ui.interact(frame.response.rect, ui.scope_id().with(("toast", i)), Sense::click()).clicked()
    })
    .inner
}

/// Une action destructrice en deux temps, sur place : un bouton rouge ; une fois cliqué, « Sûr ? »
/// + confirmer + annuler pendant 5 s. Renvoie vrai à la confirmation.
pub fn confirm_inline(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    label: &str,
    confirm: &str,
) -> bool {
    const ARMED_FOR: f64 = 5.0;
    let id = ui.scope_id().with(("confirm_inline", id_salt));
    let now = ui.input(|i| i.time);
    let armed: Option<f64> = ui.data(|d| d.get_temp(id));
    if armed.as_ref().is_none_or(|t| now - t >= ARMED_FOR) {
        if button(ui, label, ButtonKind::Danger).clicked() {
            ui.data_mut(|d| d.insert_temp(id, now));
        }
        false
    } else {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
        let mut done = false;
        ui.horizontal(|ui| {
            ui.label(theme::T_XS.rich("Sûr ?", theme::SUB));
            if button(ui, confirm, ButtonKind::Danger).clicked() {
                done = true;
            }
            if button(ui, "Annuler", ButtonKind::Ghost).clicked() {
                ui.data_mut(|d| d.remove::<f64>(id));
            }
        });
        if done {
            ui.data_mut(|d| d.remove::<f64>(id));
        }
        done
    }
}
