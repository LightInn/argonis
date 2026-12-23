//! Les boutons et les champs.

use super::{Color32, Icon, Rect, Sense, Vec2, egui, galley, gel, hand, hover_t, theme};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonKind {
    /// L'action principale d'un écran (une seule)
    Primary,
    Secondary,
    /// Une action discrète, sans bordure
    Ghost,
    Danger,
}

/// Un bouton de `CONTROL_H` de haut, avec une icône facultative.
pub fn button_ex(ui: &mut egui::Ui, icon: Option<Icon>, text: &str, kind: ButtonKind, enabled: bool) -> egui::Response {
    let ty = theme::T_13.strong();
    // Couleur laissée en blanc de substitution : l'encre de l'état est choisie à la peinture
    let label = galley(ui, ty, text, Color32::PLACEHOLDER, f32::INFINITY);
    let icon_w = if icon.is_some() { 16.0 + theme::S2 } else { 0.0 };
    let pad = 14.0;
    let width = label.size().x + icon_w + pad * 2.0;
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(width.max(if text.is_empty() { theme::CONTROL_H } else { 0.0 }), theme::CONTROL_H),
        sense,
    );
    if ui.is_rect_visible(rect) {
        let t = if enabled { hover_t(ui, resp.id, resp.hovered()) } else { 0.0 };
        let pressed = enabled && resp.is_pointer_button_down_on();
        let (fill, ink) = match kind {
            ButtonKind::Primary => (theme::lerp(theme::TEXT, Color32::WHITE, t), theme::ON_TEXT),
            ButtonKind::Secondary => {
                (theme::lerp(theme::PANEL, theme::CARD_HI, t), theme::lerp(theme::SUB2, theme::TEXT, t))
            }
            ButtonKind::Ghost => (theme::HOVER_CTRL.gamma_multiply(t), theme::lerp(theme::SUB, theme::TEXT, t)),
            ButtonKind::Danger => (
                theme::lerp(theme::PANEL, theme::tint(theme::ROSE, 0.14), t),
                theme::lerp(theme::ROSE, theme::ROSE_SOFT, t * 0.6),
            ),
        };
        let fill = if pressed { theme::lerp(fill, Color32::BLACK, 0.16) } else { fill };
        let dim = |c: Color32| if enabled { c } else { c.gamma_multiply(0.42) };
        let style = if kind == ButtonKind::Ghost { gel::Style::Wash } else { gel::Style::Raised };
        if kind != ButtonKind::Ghost || t > 0.01 {
            gel::surface(ui, rect, style, (4.0, dim(fill)), t);
        }
        let p = ui.painter();
        let mut x = rect.left() + (rect.width() - label.size().x - icon_w) / 2.0;
        if let Some(i) = icon {
            let r = Rect::from_center_size(egui::pos2(x + 8.0, rect.center().y), Vec2::splat(16.0));
            super::super::icons::paint(p, i, r, dim(ink));
            x += icon_w;
        }
        p.galley(egui::pos2(x, rect.center().y - label.size().y / 2.0), label, dim(ink));
        if resp.has_focus() {
            theme::focus_ring(p, rect, theme::R_MD + 4);
        }
    }
    if enabled {
        hand(ui, &resp);
    }
    resp
}

pub fn button(ui: &mut egui::Ui, text: &str, kind: ButtonKind) -> egui::Response {
    button_ex(ui, None, text, kind, true)
}

/// Un bouton carré, une icône seule, avec son infobulle.
pub fn icon_button(ui: &mut egui::Ui, icon: Icon, tip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(theme::CONTROL_SM + 2.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let t = hover_t(ui, resp.id, resp.hovered());
        if t > 0.01 {
            gel::surface(ui, rect, gel::Style::Raised, (4.0, theme::lerp(theme::PANEL, theme::CARD_HI, t)), t);
        }
        super::super::icons::paint(
            ui.painter(),
            icon,
            Rect::from_center_size(rect.center(), Vec2::splat(15.0)),
            theme::lerp(theme::SUB, theme::TEXT, t),
        );
        if resp.has_focus() {
            theme::focus_ring(ui.painter(), rect, 16);
        }
    }
    hand(ui, &resp);
    resp.on_hover_text(tip)
}

/// Un champ de texte d'une ligne, à la hauteur des contrôles, avec un anneau quand il a le clavier.
pub fn text_field(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) -> egui::Response {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, theme::CONTROL_H), Sense::hover());
    let inner = rect.shrink2(Vec2::new(16.0, 0.0));
    let idx = gel::reserve(ui);
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner));
    let resp = child.add_sized(
        inner.size(),
        egui::TextEdit::singleline(value)
            .hint_text(theme::T_SM.rich(hint, theme::DISABLED_TEXT))
            .frame(egui::Frame::NONE)
            .margin(egui::Margin::ZERO)
            .align(egui::Align2::LEFT_CENTER)
            .font(theme::T_SM.font()),
    );
    let focus = resp.has_focus();
    gel::surface_at(
        ui,
        (idx, rect),
        gel::Style::Inset,
        (f32::from(theme::R_MD), if focus { theme::lerp(theme::FIELD, theme::PRIMARY, 0.08) } else { theme::FIELD }),
        0.0,
    );
    if focus {
        theme::focus_ring(ui.painter(), rect, 16);
    }
    resp
}
