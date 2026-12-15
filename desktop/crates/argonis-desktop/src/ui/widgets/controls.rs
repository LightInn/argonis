//! Boutons, contrôles segmentés, pastilles à cocher, interrupteurs, champs.

use super::*;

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
    let g = galley(ui, ty, text, Color32::WHITE, f32::INFINITY);
    let icon_w = if icon.is_some() { 16.0 + theme::S2 } else { 0.0 };
    let pad = 14.0;
    let w = g.size().x + icon_w + pad * 2.0;
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(w.max(if text.is_empty() { theme::CONTROL_H } else { 0.0 }), theme::CONTROL_H),
        sense,
    );
    if ui.is_rect_visible(rect) {
        let t = if enabled { hover_t(ui, resp.id, resp.hovered()) } else { 0.0 };
        let pressed = enabled && resp.is_pointer_button_down_on();
        let (fill, border, ink) = match kind {
            ButtonKind::Primary => {
                (theme::lerp(theme::PRIMARY, theme::PRIMARY_SOFT, t * 0.5), Color32::TRANSPARENT, theme::ON_PRIMARY)
            }
            ButtonKind::Secondary => (
                theme::lerp(theme::CARD, theme::HOVER_CTRL, t),
                theme::lerp(theme::CONTROL_BORDER, theme::BORDER_HI, t),
                theme::lerp(theme::SUB2, theme::TEXT, t),
            ),
            ButtonKind::Ghost => (
                theme::lerp(Color32::TRANSPARENT, theme::HOVER_ROW, t),
                Color32::TRANSPARENT,
                theme::lerp(theme::SUB, theme::TEXT, t),
            ),
            ButtonKind::Danger => (
                theme::lerp(theme::CARD, theme::tint(theme::ROSE, 0.22), t),
                theme::lerp(theme::CONTROL_BORDER, theme::ROSE.gamma_multiply(0.6), t),
                theme::lerp(theme::ROSE_SOFT, theme::ROSE, t * 0.6),
            ),
        };
        let fill = if pressed { theme::lerp(fill, Color32::BLACK, 0.18) } else { fill };
        let dim = |c: Color32| if enabled { c } else { c.gamma_multiply(0.38) };
        let p = ui.painter();
        p.rect_filled(rect, theme::r(theme::R_MD), dim(fill));
        if border != Color32::TRANSPARENT {
            p.rect_stroke(rect, theme::r(theme::R_MD), stroke(dim(border)), egui::StrokeKind::Inside);
        }
        let mut x = rect.left() + (rect.width() - g.size().x - icon_w) / 2.0;
        if let Some(i) = icon {
            let r = Rect::from_center_size(egui::pos2(x + 8.0, rect.center().y), Vec2::splat(16.0));
            super::super::icons::paint(p, i, r, dim(ink));
            x += icon_w;
        }
        p.galley(egui::pos2(x, rect.center().y - g.size().y / 2.0), g, dim(ink));
        if resp.has_focus() {
            theme::focus_ring(p, rect, theme::R_MD);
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

pub fn icon_button_text(ui: &mut egui::Ui, icon: Icon, text: &str, kind: ButtonKind) -> egui::Response {
    button_ex(ui, Some(icon), text, kind, true)
}

/// Un bouton carré, une icône seule, avec son infobulle.
pub fn icon_button(ui: &mut egui::Ui, icon: Icon, tip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(theme::CONTROL_SM), Sense::click());
    if ui.is_rect_visible(rect) {
        let t = hover_t(ui, resp.id, resp.hovered());
        ui.painter().rect_filled(rect, theme::r(theme::R_MD), theme::lerp(Color32::TRANSPARENT, theme::HOVER_CTRL, t));
        super::super::icons::paint(
            ui.painter(),
            icon,
            Rect::from_center_size(rect.center(), Vec2::splat(15.0)),
            theme::lerp(theme::SUB, theme::TEXT, t),
        );
        if resp.has_focus() {
            theme::focus_ring(ui.painter(), rect, theme::R_MD);
        }
    }
    hand(ui, &resp);
    resp.on_hover_text(tip)
}

/// Une pastille à cocher (filtre) : teinte turquoise quand elle est active.
pub fn pill(ui: &mut egui::Ui, text: &str, selected: bool) -> egui::Response {
    let ty = theme::T_13;
    let g = galley(ui, ty, text, Color32::WHITE, f32::INFINITY);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 26.0, theme::CONTROL_H), Sense::click());
    if ui.is_rect_visible(rect) {
        let t = hover_t(ui, resp.id, resp.hovered());
        let s = ui.ctx().animate_bool_with_time(
            resp.id.with("sel"),
            selected,
            if motion::enabled() { motion::HOVER } else { 0.0 },
        );
        let fill = theme::lerp(theme::lerp(theme::CARD, theme::HOVER_CTRL, t), theme::tint(theme::PRIMARY, 0.14), s);
        let border = theme::lerp(theme::lerp(theme::CONTROL_BORDER, theme::BORDER_HI, t), theme::selected_stroke(), s);
        let ink = theme::lerp(theme::lerp(theme::SUB2, theme::TEXT, t), theme::PRIMARY_SOFT, s);
        ui.painter().rect_filled(rect, theme::r(theme::R_MD), fill);
        ui.painter().rect_stroke(rect, theme::r(theme::R_MD), stroke(border), egui::StrokeKind::Inside);
        let g = galley(ui, ty, text, ink, f32::INFINITY);
        ui.painter().galley(egui::pos2(rect.left() + 13.0, rect.center().y - g.size().y / 2.0), g, ink);
        if resp.has_focus() {
            theme::focus_ring(ui.painter(), rect, theme::R_MD);
        }
    }
    hand(ui, &resp);
    resp
}

/// Un contrôle segmenté dont le pouce glisse d'un choix à l'autre. Renvoie le choix cliqué.
pub fn segmented(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    labels: &[&str],
    current: usize,
) -> Option<usize> {
    let id = ui.scope_id().with(("segmented", id_salt));
    let ty = theme::T_13.strong();
    let widths: Vec<f32> = labels.iter().map(|l| text_width(ui, ty, l) + 28.0).collect();
    let total: f32 = widths.iter().sum::<f32>() + 8.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total, theme::CONTROL_H), Sense::hover());
    let mut clicked = None;
    if !ui.is_rect_visible(rect) {
        return None;
    }
    ui.painter().rect_filled(rect, theme::r(theme::R_MD), theme::INSET);
    // Position du pouce, animée
    let mut x = rect.left() + 4.0;
    let mut spans = Vec::new();
    for w in &widths {
        spans.push((x, x + w));
        x += w;
    }
    let cur = spans.get(current).copied().unwrap_or((rect.left(), rect.left()));
    let thumb_l = motion::ease(ui.ctx(), id.with("l"), cur.0, motion::MOVE);
    let thumb_r = motion::ease(ui.ctx(), id.with("r"), cur.1, motion::MOVE);
    let thumb = Rect::from_min_max(egui::pos2(thumb_l, rect.top() + 3.0), egui::pos2(thumb_r, rect.bottom() - 3.0));
    ui.painter().rect_filled(thumb, theme::r(theme::R_SM), theme::tint(theme::PRIMARY, 0.14));
    ui.painter().rect_stroke(thumb, theme::r(theme::R_SM), stroke(theme::selected_stroke()), egui::StrokeKind::Inside);
    for (i, ((l, r), label)) in spans.iter().zip(labels).enumerate() {
        let cell = Rect::from_min_max(egui::pos2(*l, rect.top()), egui::pos2(*r, rect.bottom()));
        let resp = ui.interact(cell, id.with(i), Sense::click());
        let t = hover_t(ui, resp.id, resp.hovered());
        let ink = if i == current { theme::PRIMARY_SOFT } else { theme::lerp(theme::SUB, theme::TEXT, t) };
        let g = galley(ui, ty, label, ink, f32::INFINITY);
        ui.painter().galley(egui::pos2(cell.center().x - g.size().x / 2.0, cell.center().y - g.size().y / 2.0), g, ink);
        hand(ui, &resp);
        if resp.clicked() && i != current {
            clicked = Some(i);
        }
    }
    clicked
}

/// Un interrupteur 36 × 20 dont le bouton glisse.
pub fn switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(36.0, 20.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let k = motion::spring(ui.ctx().animate_bool_with_time(
            resp.id.with("on"),
            *on,
            if motion::enabled() { motion::MOVE } else { 0.0 },
        ));
        let t = hover_t(ui, resp.id, resp.hovered());
        let track = theme::lerp(theme::lerp(theme::INSET, theme::HOVER_CTRL, t), theme::PRIMARY, k.clamp(0.0, 1.0));
        ui.painter().rect_filled(rect, theme::r(10), track);
        let x = rect.left() + 10.0 + 16.0 * k;
        ui.painter().circle_filled(
            egui::pos2(x, rect.center().y),
            7.0,
            theme::lerp(theme::SUB2, theme::ON_PRIMARY, k.clamp(0.0, 1.0)),
        );
        if resp.has_focus() {
            theme::focus_ring(ui.painter(), rect, 10);
        }
    }
    hand(ui, &resp);
    resp
}

/// Une ligne de réglage : titre et explication à gauche, contrôle à droite.
pub fn setting_row(ui: &mut egui::Ui, title: &str, hint: &str, control: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_max_width((ui.available_width() - 220.0).max(160.0));
            ui.label(theme::T_SM.strong().rich(title, theme::TEXT));
            if !hint.is_empty() {
                ui.label(theme::T_XS.rich(hint, theme::SUB));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), control);
    });
}

pub fn switch_row(ui: &mut egui::Ui, on: &mut bool, title: &str, hint: &str) -> bool {
    let mut changed = false;
    setting_row(ui, title, hint, |ui| changed = switch(ui, on).changed());
    changed
}

/// Un champ de texte d'une ligne, à la hauteur des contrôles, avec un anneau quand il a le clavier.
pub fn text_field(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) -> egui::Response {
    let resp = ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(theme::T_SM.rich(hint, theme::DISABLED_TEXT))
            .desired_width(width)
            .margin(egui::Margin::symmetric(10, 8))
            .font(theme::T_SM.font()),
    );
    if resp.has_focus() {
        theme::focus_ring(ui.painter(), resp.rect, theme::R_MD);
    }
    resp
}

/// Un champ de recherche : loupe à gauche, texte, croix pour effacer.
pub fn search_field(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) -> egui::Response {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, theme::CONTROL_H), Sense::hover());
    // Le fond est réservé avant le texte pour passer dessous, puis rempli quand on sait si le champ a le clavier
    let bg = ui.painter().add(egui::Shape::Noop);
    let inner =
        Rect::from_min_max(egui::pos2(rect.left() + 30.0, rect.top()), egui::pos2(rect.right() - 28.0, rect.bottom()));
    let resp = ui.put(
        inner,
        egui::TextEdit::singleline(value)
            .hint_text(theme::T_SM.rich(hint, theme::DISABLED_TEXT))
            .frame(egui::Frame::NONE)
            .margin(egui::Margin::symmetric(0, 8))
            .font(theme::T_SM.font()),
    );
    let focus = resp.has_focus();
    ui.painter().set(
        bg,
        egui::Shape::Vec(vec![
            egui::Shape::rect_filled(rect, theme::r(theme::R_MD), theme::FIELD),
            egui::Shape::rect_stroke(
                rect,
                theme::r(theme::R_MD),
                stroke(if focus { theme::PRIMARY } else { theme::CONTROL_BORDER }),
                egui::StrokeKind::Inside,
            ),
        ]),
    );
    super::super::icons::paint(
        ui.painter(),
        Icon::Search,
        Rect::from_center_size(egui::pos2(rect.left() + 16.0, rect.center().y), Vec2::splat(14.0)),
        if focus { theme::PRIMARY } else { theme::SUB },
    );
    let mut resp = resp;
    if !value.is_empty() {
        let x = Rect::from_center_size(egui::pos2(rect.right() - 15.0, rect.center().y), Vec2::splat(20.0));
        let xr = ui.interact(x, resp.id.with("clear"), Sense::click());
        let t = hover_t(ui, xr.id, xr.hovered());
        super::super::icons::paint(
            ui.painter(),
            Icon::Close,
            Rect::from_center_size(x.center(), Vec2::splat(10.0)),
            theme::lerp(theme::SUB, theme::TEXT, t),
        );
        hand(ui, &xr);
        if xr.clicked() {
            value.clear();
            resp.mark_changed();
        }
    }
    resp
}

/// Un choix dans une liste, au style des contrôles.
pub fn select<T: PartialEq + Clone>(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    current: &mut T,
    options: &[(T, String)],
    width: f32,
) -> bool {
    let mut changed = false;
    let label = options.iter().find(|(v, _)| v == current).map(|(_, l)| l.as_str()).unwrap_or("");
    egui::ComboBox::from_id_salt(id_salt)
        .width(width)
        .height(theme::CONTROL_H)
        .selected_text(theme::T_SM.rich(label, theme::TEXT))
        .show_ui(ui, |ui| {
            for (v, l) in options {
                if ui.selectable_label(v == current, theme::T_SM.rich(l, theme::TEXT)).clicked() && v != current {
                    *current = v.clone();
                    changed = true;
                }
            }
        });
    changed
}
