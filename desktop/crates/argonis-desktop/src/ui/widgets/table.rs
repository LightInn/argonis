//! Le tableau de données : colonnes à largeur calculée, en-tête fixe, lignes qui réagissent au
//! pointeur, colonnes peu prioritaires retirées sur une fenêtre étroite plutôt que d'écraser
//! toutes les autres.

use super::{Color32, Icon, Rect, Sense, Type, Vec2, egui, galley, gel, hand, hover_t, motion, theme};
use crate::common::num;

/// Une colonne d'un `table`
#[derive(Clone, Copy, Debug)]
pub struct Col {
    /// Ce que la colonne montre ; aussi sa clé de tri
    pub key: u8,
    pub title: &'static str,
    /// Dit quand le pointeur reste sur le titre
    pub hint: &'static str,
    /// Largeur sous laquelle elle ne descend pas, et sa part de la place restante
    pub min: f32,
    pub grow: f32,
    /// Texte à gauche, chiffres à droite
    pub align: egui::Align,
    pub sortable: bool,
    /// Le premier clic trie de la plus haute valeur
    pub desc_first: bool,
    /// 0 = toujours visible ; 1, 2, 3 = masquée d'abord quand les minimums ne tiennent pas (3 d'abord)
    pub priority: u8,
    /// Largeur qu'elle ne dépasse pas (0 = sans plafond) : la place qu'elle prendrait va aux autres
    pub max: f32,
}

impl Default for Col {
    fn default() -> Self {
        Self {
            key: 0,
            title: "",
            hint: "",
            min: 60.0,
            grow: 0.0,
            align: egui::Align::Min,
            sortable: false,
            desc_first: false,
            priority: 0,
            max: 0.0,
        }
    }
}

/// Écart entre deux colonnes
pub const COL_GAP: f32 = theme::S4;
/// Retrait latéral des cellules, de l'en-tête et des filets
pub const TABLE_PAD: f32 = 12.0;

/// Où va chaque colonne pour un tableau dont le cadre intérieur commence à `left` et fait `width`
/// de large (`None` = masquée). Les colonnes sont retirées, le plus grand numéro de `priority`
/// d'abord (la plus à droite à égalité), jusqu'à ce que minimums et écarts tiennent ; la place
/// restante est répartie selon `grow` ; si les colonnes toujours visibles ne tiennent pas, elles
/// sont écrasées proportionnellement. Pur et testé.
pub fn table_layout(left: f32, width: f32, cols: &[Col]) -> Vec<Option<egui::Rangef>> {
    let inner = width - 2.0 * TABLE_PAD;
    let mut shown: Vec<bool> = vec![true; cols.len()];
    let need = |shown: &[bool]| {
        let n = shown.iter().filter(|s| **s).count();
        cols.iter().zip(shown).filter(|(_, s)| **s).map(|(c, _)| c.min).sum::<f32>()
            + COL_GAP * num::f32_of(n.saturating_sub(1))
    };
    while need(&shown) > inner {
        let drop = cols
            .iter()
            .enumerate()
            .filter(|(i, c)| shown[*i] && c.priority > 0)
            .max_by_key(|(i, c)| (c.priority, *i))
            .map(|(i, _)| i);
        match drop {
            Some(i) => shown[i] = false,
            None => break,
        }
    }
    let n = shown.iter().filter(|s| **s).count();
    let room = inner - COL_GAP * num::f32_of(n.saturating_sub(1));
    let min: f32 = cols.iter().zip(&shown).filter(|(_, s)| **s).map(|(c, _)| c.min).sum();
    let squeeze = if room < min { (room / min.max(1.0)).max(0.0) } else { 1.0 };
    let mut widths: Vec<f32> = cols.iter().map(|c| c.min * squeeze).collect();
    let mut open: Vec<bool> = cols.iter().zip(&shown).map(|(c, s)| *s && c.grow > 0.0).collect();
    let mut extra = (room - min).max(0.0);
    let mut capped_any = false;
    for _ in 0..cols.len() {
        let grow: f32 = cols.iter().zip(&open).filter(|(_, o)| **o).map(|(c, _)| c.grow).sum();
        if extra <= 0.01 || grow <= 0.0 {
            break;
        }
        let mut used = 0.0;
        let mut capped = false;
        for (i, c) in cols.iter().enumerate() {
            if !open[i] {
                continue;
            }
            let mut add = extra * c.grow / grow;
            if c.max > 0.0 && widths[i] + add >= c.max {
                add = (c.max - widths[i]).max(0.0);
                open[i] = false;
                capped = true;
                capped_any = true;
            }
            widths[i] += add;
            used += add;
        }
        extra -= used;
        if !capped {
            break;
        }
    }
    if capped_any && extra > 0.01 {
        let free: f32 = cols.iter().zip(&shown).filter(|(c, s)| **s && c.max <= 0.0).map(|(c, _)| c.min).sum();
        if free > 0.0 {
            for (i, c) in cols.iter().enumerate() {
                if shown[i] && c.max <= 0.0 {
                    widths[i] += extra * c.min / free;
                }
            }
        }
    }
    let mut x = left + TABLE_PAD;
    cols.iter()
        .zip(&shown)
        .enumerate()
        .map(|(i, (_, s))| {
            if !*s {
                return None;
            }
            let r = egui::Rangef::new(x, x + widths[i]);
            x += widths[i] + COL_GAP;
            Some(r)
        })
        .collect()
}

/// La ligne de titres (`TABLE_HEAD_H`) à la position courante : un clic sur un titre triable
/// renvoie sa clé. Les titres triables montrent une double chevron discrète, l'actif une flèche
/// turquoise.
pub fn table_head(
    ui: &mut egui::Ui,
    id_salt: &str,
    cols: &[Col],
    xs: &[Option<egui::Rangef>],
    sort: (u8, bool),
) -> Option<u8> {
    let id = ui.scope_id().with(("table_head", id_salt));
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), theme::TABLE_HEAD_H), Sense::hover());
    ui.painter().rect_filled(
        rect,
        egui::CornerRadius { nw: theme::R_LG - 1, ne: theme::R_LG - 1, sw: 0, se: 0 },
        Color32::from_black_alpha(48),
    );
    let mut clicked = None;
    for (c, x) in cols.iter().zip(xs) {
        let Some(x) = x else { continue };
        let cell =
            Rect::from_min_max(egui::pos2(x.min - theme::S2, rect.top()), egui::pos2(x.max + theme::S2, rect.bottom()));
        let resp = c.sortable.then(|| ui.interact(cell, id.with(("col", c.key)), Sense::click()));
        let active = c.sortable && sort.0 == c.key;
        let t = resp.as_ref().map_or(0.0, |r| hover_t(ui, r.id, r.hovered()));
        let ink = if active { theme::TEXT } else { theme::lerp(theme::SUB, theme::SUB2, t) };
        let mark = if c.sortable { 16.0 } else { 0.0 };
        let g = galley(ui, theme::T_2XS, c.title, ink, x.span() - mark);
        let gw = g.size().x;
        let left = match c.align {
            egui::Align::Min => x.min,
            egui::Align::Center => x.center() - f32::midpoint(gw, mark),
            egui::Align::Max => x.max - gw,
        };
        ui.painter().galley(egui::pos2(left, rect.center().y - g.size().y / 2.0), g, ink);
        if c.sortable {
            let ax = if c.align == egui::Align::Max { left - 2.0 - 7.0 } else { left + gw + 2.0 + 7.0 };
            let at = Rect::from_center_size(egui::pos2(ax, rect.center().y), Vec2::splat(12.0));
            let (icon, col) = match (active, sort.1) {
                (true, true) => (Icon::ChevronDown, theme::PRIMARY),
                (true, false) => (Icon::ChevronUp, theme::PRIMARY),
                _ => (Icon::ChevronUpDown, theme::lerp(theme::MUTED, theme::SUB, t)),
            };
            super::super::icons::paint(ui.painter(), icon, at, col);
        }
        if let Some(r) = resp {
            hand(ui, &r);
            if r.clicked() {
                clicked = Some(c.key);
            }
            let tip = if c.hint.is_empty() {
                "Cliquer pour trier".to_owned()
            } else {
                format!("{}\nCliquer pour trier", c.hint)
            };
            r.on_hover_text(tip);
        } else if !c.hint.is_empty() {
            ui.interact(cell, id.with(("hint", c.key)), Sense::hover()).on_hover_text(c.hint);
        }
    }
    clicked
}

/// Le filet sous une ligne
pub fn row_hairline(ui: &egui::Ui, rect: Rect) {
    theme::divide_h(
        ui.painter(),
        egui::Rangef::new(rect.left() + TABLE_PAD, rect.right() - TABLE_PAD),
        rect.bottom() - 1.0,
    );
}

/// Une ligne cliquable de `h` de haut : un cran de surface au survol avec une chevron qui
/// apparaît au bord droit (dans la marge, jamais sur une cellule), un filet dessous, une main.
/// L'appelant peint ses cellules quand la ligne est visible.
pub fn table_row(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    h: f32,
    selected: bool,
) -> (Rect, egui::Response) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
    let resp = ui.interact(rect, ui.scope_id().with(("row", id_salt)), Sense::click());
    if ui.is_rect_visible(rect) {
        let t = hover_t(ui, resp.id, resp.hovered());
        let s = ui.ctx().animate_bool_with_time(
            resp.id.with("sel"),
            selected,
            if motion::enabled() { motion::HOVER } else { 0.0 },
        );
        let inset = rect.shrink2(Vec2::new(1.0, 0.0));
        if s > 0.0 {
            gel::surface(ui, inset, gel::Style::Wash, 0.0, theme::PRIMARY.gamma_multiply(s * 0.12), s, 0.0);
            ui.painter().rect_filled(
                Rect::from_min_size(inset.left_top(), Vec2::new(3.0, inset.height())),
                0.0,
                theme::PRIMARY.gamma_multiply(s),
            );
        }
        if t > 0.0 {
            gel::surface(ui, inset, gel::Style::Wash, 0.0, theme::HOVER_ROW.gamma_multiply(t), t, 0.0);
            let c = Rect::from_center_size(
                egui::pos2(rect.right() - TABLE_PAD / 2.0 - 3.0, rect.center().y),
                Vec2::splat(8.0),
            );
            super::super::icons::paint(ui.painter(), Icon::ChevronRight, c, theme::SUB.gamma_multiply(t));
        }
        row_hairline(ui, rect);
    }
    hand(ui, &resp);
    (rect, resp)
}

/// Une ligne qui ne réagit pas (juste le filet).
pub fn table_row_static(ui: &mut egui::Ui, h: f32) -> Rect {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
    if ui.is_rect_visible(rect) {
        row_hairline(ui, rect);
    }
    rect
}

/// Une cellule de texte dans la colonne `x`, centrée verticalement sur `y`, coupée par « … ».
pub fn cell_text(ui: &egui::Ui, x: egui::Rangef, y: f32, align: egui::Align, text: &str, ty: Type, color: Color32) {
    let g = galley(ui, ty, text, color, x.span());
    let px = match align {
        egui::Align::Min => x.min,
        egui::Align::Center => x.center() - g.size().x / 2.0,
        egui::Align::Max => x.max - g.size().x,
    };
    ui.painter().galley(egui::pos2(px, y - g.size().y / 2.0), g, color);
}

/// Une cellule à deux lignes : texte principal puis sous-texte discret.
pub fn cell_two_lines(
    ui: &egui::Ui,
    x: egui::Rangef,
    y: f32,
    main: &str,
    main_ty: Type,
    main_color: Color32,
    sub: &str,
) {
    cell_text(ui, x, y - 9.0, egui::Align::Min, main, main_ty, main_color);
    if !sub.is_empty() {
        cell_text(ui, x, y + 9.0, egui::Align::Min, sub, theme::T_XS, theme::SUB);
    }
}

/// Une pastille teintée peinte dans une cellule.
pub fn cell_chip(ui: &egui::Ui, x: egui::Rangef, y: f32, text: &str, color: Color32) {
    let ty = theme::T_XS.strong();
    let g = galley(ui, ty, text, color, x.span() - 20.0);
    let rect = Rect::from_min_size(
        egui::pos2(x.min, y - theme::CHIP_H / 2.0),
        Vec2::new((g.size().x + 20.0).min(x.span()), theme::CHIP_H),
    );
    ui.painter().rect_filled(Rect::from_center_size(egui::pos2(rect.left() + 4.0, y), Vec2::splat(8.0)), 0.0, color);
    ui.painter().galley(egui::pos2(rect.left() + 14.0, y - g.size().y / 2.0), g, theme::SUB2);
}

/// Un cadre pour un tableau : bordure fine, fond de carte, coins ronds, sans marge intérieure.
pub fn table_frame<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let idx = gel::reserve(ui);
    let out = egui::Frame::new().inner_margin(egui::Margin::same(1)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        add(ui)
    });
    gel::surface_at(ui, idx, out.response.rect, gel::Style::Raised, f32::from(theme::R_LG), theme::PANEL, 0.0);
    out.inner
}
