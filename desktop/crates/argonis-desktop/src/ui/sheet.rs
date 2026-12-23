//! Le panneau de droite : le détail de la ligne ouverte. Le contenu défile ; les actions restent
//! au pied, et une ligne dit ce que fera celle que l'on survole, avant de cliquer.

use eframe::egui::{self, Pos2, Rect, Sense, Vec2};

use super::arm::Armed;
use super::icons::{self, Icon};
use super::widgets::{self as w, ButtonKind};
use super::{cell, theme};
use crate::common::{num, text};
use crate::table::Tone;
use crate::views::{Act, Block, Detail, Intent};

#[derive(Default)]
pub struct SheetState {
    /// La raison saisie, pour les actions qui l'exigent
    pub note: String,
    /// L'action qui attend son second clic, et depuis quand
    armed: Armed,
    /// La ligne pour laquelle la raison a été saisie
    key: u64,
}

impl SheetState {
    /// La ligne montrée change : la raison et la confirmation de l'autre ne valent plus
    pub fn follow(&mut self, key: u64) {
        if self.key != key {
            *self = Self { key, ..Self::default() };
        }
    }
}

#[expect(clippy::large_enum_variant, reason = "une valeur par clic, aussitôt consommée")]
pub enum Outcome {
    Close,
    Run(Intent, String),
}

pub fn show(ui: &mut egui::Ui, detail: &Detail, state: &mut SheetState, loading: bool) -> Option<Outcome> {
    let mut out = None;
    let area = ui.available_rect_before_wrap();
    ui.painter().rect_filled(area, 0.0, theme::PANEL);
    ui.painter().vline(area.left(), area.y_range(), egui::Stroke::new(1.0, theme::BORDER_HI));
    let inner = area.shrink2(Vec2::new(theme::S4, theme::S4));
    ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
        if head(ui, detail) {
            out = Some(Outcome::Close);
        }
        egui::Panel::bottom("sheet-acts").frame(egui::Frame::new()).show_separator_line(false).show(ui, |ui| {
            if let Some(o) = footer(ui, &detail.acts, state) {
                out = Some(o);
            }
        });
        egui::ScrollArea::vertical().id_salt(("sheet", state.key)).auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = theme::S2;
            for block in &detail.blocks {
                if let Some(intent) = paint_block(ui, block) {
                    out = Some(Outcome::Run(intent, String::new()));
                }
            }
            if loading {
                loading_block(ui);
            }
        });
    });
    out
}

/// Le titre, sa croix, le sous-titre et les pastilles ; rend vrai si on ferme
fn head(ui: &mut egui::Ui, detail: &Detail) -> bool {
    let mut close = false;
    ui.horizontal_top(|ui| {
        let width = ui.available_width() - 36.0;
        ui.vertical(|ui| {
            ui.set_width(width);
            let title = text::line(&detail.title).into_owned();
            ui.add(egui::Label::new(theme::F_MD.rich(title, theme::TEXT)).wrap().selectable(true));
        });
        close = w::icon_button(ui, Icon::Close, "Fermer  (Échap)").clicked();
    });
    if !detail.subtitle.is_empty() {
        let sub = text::line(&detail.subtitle).into_owned();
        ui.add(egui::Label::new(theme::T_13.rich(sub, theme::SUB2)).wrap().selectable(true));
    }
    if !detail.badges.is_empty() {
        ui.horizontal_wrapped(|ui| {
            for (label, tone) in &detail.badges {
                let ink = cell::color(*tone);
                let g = w::galley(ui, theme::T_XS.strong(), &text::line(label), ink, 200.0);
                let (rect, _) = ui.allocate_exact_size(Vec2::new(g.size().x + 12.0, 20.0), Sense::hover());
                ui.painter().rect_filled(rect, theme::r(theme::R_XS), theme::tint(ink, 0.14));
                ui.painter().galley(Pos2::new(rect.left() + 6.0, rect.center().y - g.size().y / 2.0), g, ink);
            }
        });
    }
    ui.add_space(theme::S2);
    w::rule(ui);
    ui.add_space(theme::S2);
    close
}

fn label(ui: &mut egui::Ui, ty: theme::Type, s: &str, tone: Tone) {
    let ink = if tone == Tone::Neutral { theme::SUB2 } else { cell::color(tone) };
    ui.add(egui::Label::new(ty.rich(text::clean(s), ink)).wrap().selectable(true));
}

fn paint_block(ui: &mut egui::Ui, block: &Block) -> Option<Intent> {
    match block {
        Block::Heading(s) => {
            ui.add_space(theme::S2);
            ui.label(theme::T_XS.strong().rich(text::line(s), theme::TEXT));
        }
        Block::Text(s, tone) => label(ui, theme::T_13, s, *tone),
        Block::Facts(facts) => facts_grid(ui, facts),
        Block::Steps(steps) => {
            for (i, step) in steps.iter().enumerate() {
                ui.horizontal_top(|ui| {
                    ui.label(theme::T_MONO_XS.rich(format!("{}.", i + 1), theme::PRIMARY));
                    label(ui, theme::T_13, step, Tone::Neutral);
                });
            }
        }
        Block::Command(command) => return command_box(ui, command),
        Block::Links(links) => return links_list(ui, links),
        Block::Row { title, sub, tone, go } => return sub_row(ui, (title, sub), *tone, go.as_ref()),
        Block::Gauge(parts) => gauge(ui, parts),
    }
    None
}

fn facts_grid(ui: &mut egui::Ui, facts: &[(&'static str, String, Tone)]) {
    for (name, value, tone) in facts {
        ui.horizontal_top(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(108.0, 18.0), Sense::hover());
            let g = w::galley(ui, theme::T_XS, name, theme::SUB, 108.0);
            ui.painter().galley(Pos2::new(rect.left(), rect.center().y - g.size().y / 2.0), g, theme::SUB);
            label(ui, theme::T_13, value, *tone);
        });
    }
}

/// La commande telle qu'elle sera copiée ; une commande qui porte des caractères invisibles
/// n'est pas proposée à la copie
fn command_box(ui: &mut egui::Ui, command: &str) -> Option<Intent> {
    let suspicious = text::suspicious(command);
    let mut copy = false;
    egui::Frame::new().fill(theme::INSET).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let shown = text::clean(command.trim_end());
        ui.add(egui::Label::new(theme::T_MONO.rich(shown, theme::TEXT)).wrap().selectable(!suspicious));
        if suspicious {
            label(
                ui,
                theme::T_XS,
                "Cette commande porte des caractères invisibles : ne la recopiez pas.",
                Tone::Danger,
            );
        } else {
            copy = w::button_ex(ui, Some(Icon::Command), "Copier", ButtonKind::Secondary, true)
                .on_hover_text("Copie la commande ; rien n'est exécuté")
                .clicked();
        }
    });
    copy.then(|| Intent::Copy(command.trim_end().to_owned()))
}

/// Des liens externes, `https` seulement, leur adresse au survol
fn links_list(ui: &mut egui::Ui, links: &[(String, String)]) -> Option<Intent> {
    let mut go = None;
    for (name, url) in links {
        if !url.starts_with("https://") || text::suspicious(url) {
            continue;
        }
        let shown = text::line(name).into_owned();
        let resp = ui.add(
            egui::Label::new(theme::T_13.rich(format!("{shown} ↗"), theme::PRIMARY)).truncate().sense(Sense::click()),
        );
        w::hand(ui, &resp);
        let resp = resp.on_hover_text(url.as_str());
        if resp.clicked() {
            go = Some(Intent::OpenUrl(url.clone()));
        }
    }
    go
}

fn sub_row(ui: &mut egui::Ui, (title, sub): (&str, &str), tone: Tone, go: Option<&Intent>) -> Option<Intent> {
    let width = ui.available_width();
    let sense = if go.is_some() { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 28.0), sense);
    if go.is_some() {
        let hover = w::hover_t(ui, resp.id, resp.hovered());
        ui.painter().rect_filled(rect, theme::r(theme::R_SM), theme::HOVER_CTRL.gamma_multiply(hover));
        w::hand(ui, &resp);
        let chevron = Rect::from_center_size(Pos2::new(rect.right() - 10.0, rect.center().y), Vec2::splat(10.0));
        icons::paint(ui.painter(), Icon::ChevronRight, chevron, theme::SUB);
    }
    let mark = Rect::from_center_size(Pos2::new(rect.left() + 8.0, rect.center().y), Vec2::splat(6.0));
    ui.painter().rect_filled(mark, 0.0, cell::color(tone));
    let first = w::galley(ui, theme::T_13, &text::line(title), theme::TEXT, width * 0.55);
    let used = first.size().x;
    ui.painter().galley(Pos2::new(rect.left() + 20.0, rect.center().y - first.size().y / 2.0), first, theme::TEXT);
    let second = w::galley(ui, theme::T_XS, &text::line(sub), theme::SUB, (width - used - 52.0).max(8.0));
    let at = Pos2::new(rect.left() + 28.0 + used, rect.center().y - second.size().y / 2.0);
    ui.painter().galley(at, second, theme::SUB);
    go.filter(|_| resp.clicked()).cloned()
}

/// Les parts d'une note, chacune avec sa jauge
fn gauge(ui: &mut egui::Ui, parts: &[(String, u32, u32)]) {
    for (name, value, max) in parts {
        // La barre de défilement passe à droite : les chiffres restent à côté d'elle
        let width = ui.available_width() - 14.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 18.0), Sense::hover());
        let g = w::galley(ui, theme::T_XS, name, theme::SUB2, 160.0);
        ui.painter().galley(Pos2::new(rect.left(), rect.center().y - g.size().y / 2.0), g, theme::SUB2);
        let track = Rect::from_min_max(
            Pos2::new(rect.left() + 168.0, rect.center().y - 3.0),
            Pos2::new(rect.right() - 36.0, rect.center().y + 3.0),
        );
        if track.width() > 8.0 {
            ui.painter().rect_filled(track, 0.0, theme::TILE);
            let share = num::f32_of_u32(*value) / num::f32_of_u32((*max).max(1));
            let fill = Rect::from_min_size(track.min, Vec2::new(track.width() * share.min(1.0), track.height()));
            ui.painter().rect_filled(fill, 0.0, theme::PRIMARY);
        }
        let n = w::galley(ui, theme::T_XS.mono(), &format!("+{value}"), theme::TEXT, 40.0);
        let at = Pos2::new(rect.right() - n.size().x, rect.center().y - n.size().y / 2.0);
        ui.painter().galley(at, n, theme::TEXT);
    }
}

/// La fiche arrive : la place de sa description, à sa taille
fn loading_block(ui: &mut egui::Ui) {
    ui.add_space(theme::S2);
    let width = ui.available_width();
    for part in [0.3, 1.0, 0.95, 0.7] {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 14.0), Sense::hover());
        let bar = Rect::from_min_size(rect.min, Vec2::new(width * part, 10.0));
        ui.painter().rect_filled(bar, 0.0, theme::TILE);
        super::fx::shimmer(ui, bar);
    }
}

/// Les actions, et la phrase qui dit ce que fera celle survolée (sinon la première)
fn footer(ui: &mut egui::Ui, acts: &[Act], state: &mut SheetState) -> Option<Outcome> {
    if acts.is_empty() {
        return None;
    }
    w::rule(ui);
    ui.add_space(theme::S2);
    if acts.iter().any(|a| a.needs_note) {
        let renaming = acts.iter().any(|a| matches!(a.intent, Intent::RenameServer(_)));
        let hint = if renaming { "Nouveau nom" } else { "Pourquoi ? (obligatoire pour certaines)" };
        w::text_field(ui, &mut state.note, hint, ui.available_width());
        ui.add_space(theme::S1);
    }
    let line = ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::hover()).0;
    let now = ui.input(|i| i.time);
    let mut shown = acts.first();
    let mut out = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::splat(theme::S2);
        for (i, act) in acts.iter().enumerate() {
            let armed = state.armed.holds(act, now);
            let enabled = !act.needs_note || !state.note.trim().is_empty();
            let resp = act_button(ui, act, (i == 0, armed), enabled);
            if resp.hovered() || resp.has_focus() {
                shown = Some(act);
            }
            if resp.clicked() && enabled {
                out = pressed(ui, act, state, now).or_else(|| out.take());
            }
        }
    });
    if let Some(act) = shown {
        let mut text = text::line(&act.consequence).into_owned();
        if act.needs_note && state.note.trim().is_empty() {
            text = format!("Remplissez d'abord le champ. {text}");
        }
        let g = ui.painter().layout(text, theme::T_XS.font(), theme::SUB, line.width());
        ui.painter().with_clip_rect(line).galley(line.min, g, theme::SUB);
    }
    out
}

/// Un clic sur un bouton : ce qui part, ou rien tant qu'il n'est pas confirmé
fn pressed(ui: &egui::Ui, act: &Act, state: &mut SheetState, now: f64) -> Option<Outcome> {
    if !state.armed.press(act, now) {
        ui.ctx().request_repaint_after(std::time::Duration::from_secs(6));
        return None;
    }
    let note = state.note.trim().to_owned();
    // La raison envoyée ne doit pas resservir à la décision suivante
    if act.needs_note {
        state.note.clear();
    }
    Some(Outcome::Run(act.intent.clone(), note))
}

/// `(principale, armée)`
pub fn act_button(ui: &mut egui::Ui, act: &Act, (first, armed): (bool, bool), enabled: bool) -> egui::Response {
    let kind = if armed || act.tone == Tone::Danger {
        ButtonKind::Danger
    } else if first {
        ButtonKind::Primary
    } else {
        ButtonKind::Secondary
    };
    let label = if armed { format!("Confirmer : {}", act.label) } else { act.label.clone() };
    w::button_ex(ui, Some(act.icon), &text::line(&label), kind, enabled)
}
