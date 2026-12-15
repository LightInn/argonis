//! Toasts et confirmation en place.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Warn,
    Error,
}

impl ToastKind {
    fn color(self) -> Color32 {
        match self {
            ToastKind::Info => theme::BLUE,
            ToastKind::Success => theme::PRIMARY,
            ToastKind::Warn => theme::GOLD,
            ToastKind::Error => theme::ROSE,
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
    pub fn new(kind: ToastKind, text: impl Into<String>) -> Toast {
        Toast { text: text.into(), kind, born: None }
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
        ((now - t.born.unwrap_or(now)) as f32) < IN + hold + OUT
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
                let age = (now - t.born.unwrap_or(now)) as f32;
                let hold = if t.kind == ToastKind::Error { 8.0 } else { 3.2 };
                let still = !motion::enabled();
                let k = if still || (IN..IN + hold).contains(&age) {
                    1.0
                } else if age < IN {
                    egui::emath::easing::cubic_out(age / IN)
                } else {
                    1.0 - egui::emath::easing::quadratic_in((age - IN - hold) / OUT)
                };
                ctx.request_repaint_after(std::time::Duration::from_millis(if k < 1.0 { 16 } else { 250 }));
                ui.scope(|ui| {
                    ui.set_opacity(k);
                    let c = t.kind.color();
                    let r = egui::Frame::new()
                        .fill(theme::POPUP)
                        .stroke(stroke(theme::lerp(theme::BORDER_HI, c, 0.5)))
                        .corner_radius(theme::r(theme::R_MD))
                        .shadow(theme::SHADOW_LG)
                        .inner_margin(egui::Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_max_width(420.0);
                            ui.horizontal(|ui| {
                                let (d, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                                ui.painter().circle_filled(d.center(), 9.0, c.gamma_multiply(0.16));
                                let icon = if t.kind == ToastKind::Success { Icon::Check } else { Icon::Warning };
                                super::super::icons::paint(ui.painter(), icon, d.shrink(3.5), c);
                                ui.add(egui::Label::new(theme::T_13.rich(&t.text, theme::TEXT)).wrap());
                            });
                        });
                    if ui.interact(r.response.rect, ui.scope_id().with(("toast", i)), Sense::click()).clicked() {
                        dismiss = Some(i);
                    }
                });
            }
        });
    if let Some(i) = dismiss {
        list.remove(i);
    }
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
    match armed.filter(|t| now - t < ARMED_FOR) {
        None => {
            if button(ui, label, ButtonKind::Danger).clicked() {
                ui.data_mut(|d| d.insert_temp(id, now));
            }
            false
        }
        Some(_) => {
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
}
