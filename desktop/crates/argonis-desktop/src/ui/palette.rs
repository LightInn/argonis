//! La palette (Ctrl K) : tout ce qu'on peut chercher ou faire, au même endroit. Vues, presets,
//! gestes, failles, machines, serveurs et commandes.

use eframe::egui::{self, Id, Pos2, Sense, Vec2};

use super::icons::{self, Icon};
use super::theme;
use super::widgets as w;
use crate::common::text;
use crate::table::query::fold;

/// Au plus autant de résultats montrés
const SHOWN: usize = 40;

pub struct Entry {
    pub icon: Icon,
    pub label: String,
    /// La nature de l'entrée, à droite
    pub kind: &'static str,
    /// Le texte replié (`fold`) dans lequel on cherche
    pub search: String,
}

impl Entry {
    pub fn new(icon: Icon, label: impl Into<String>, kind: &'static str) -> Self {
        let label = label.into();
        let search = fold(&format!("{label} {kind}"));
        Self { icon, label, kind, search }
    }
}

#[derive(Default)]
pub struct Palette {
    pub open: bool,
    query: String,
    cursor: usize,
}

impl Palette {
    pub fn toggle(&mut self) {
        *self = Self { open: !self.open, ..Self::default() };
    }

    /// Les entrées qui portent tous les termes saisis
    fn matches(&self, entries: &[Entry]) -> Vec<usize> {
        let terms: Vec<String> = self.query.split_whitespace().map(fold).collect();
        entries
            .iter()
            .enumerate()
            .filter(|(_, e)| terms.iter().all(|t| e.search.contains(t.as_str())))
            .map(|(i, _)| i)
            .take(SHOWN)
            .collect()
    }

    /// Rend l'entrée choisie
    pub fn show(&mut self, ctx: &egui::Context, entries: &[Entry]) -> Option<usize> {
        if !self.open {
            return None;
        }
        let found = self.matches(entries);
        let (up, down, enter, escape) = ctx.input_mut(|i| {
            let mut key = |k| i.consume_key(egui::Modifiers::NONE, k);
            (key(egui::Key::ArrowUp), key(egui::Key::ArrowDown), key(egui::Key::Enter), key(egui::Key::Escape))
        });
        self.cursor = if down { self.cursor + 1 } else { self.cursor.saturating_sub(usize::from(up)) };
        self.cursor = self.cursor.min(found.len().saturating_sub(1));
        let mut chosen = enter.then(|| found.get(self.cursor).copied()).flatten();
        let screen = ctx.content_rect();
        let width = 600.0_f32.min(screen.width() - 48.0);
        let area = egui::Area::new(Id::unique("palette"))
            .order(egui::Order::Foreground)
            .fixed_pos(Pos2::new(screen.center().x - width / 2.0, screen.top() + screen.height() * 0.16))
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(theme::POPUP)
                    .stroke(w::stroke(theme::BORDER_HI))
                    .shadow(theme::SHADOW_LG)
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_width(width);
                        if let Some(i) = self.body(ui, entries, &found, up || down) {
                            chosen = Some(i);
                        }
                    });
            });
        let outside = ctx.input(|i| {
            i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|p| !area.response.rect.contains(p))
        });
        if escape || outside || chosen.is_some() {
            self.open = false;
        }
        chosen
    }

    fn body(&mut self, ui: &mut egui::Ui, entries: &[Entry], found: &[usize], moved: bool) -> Option<usize> {
        let edit = egui::TextEdit::singleline(&mut self.query)
            .hint_text(
                theme::T_13.rich("Chercher une faille, une machine, un geste, une commande…", theme::DISABLED_TEXT),
            )
            .frame(egui::Frame::NONE)
            .margin(egui::Margin::symmetric(8, 8))
            .font(theme::F_MD.font())
            .desired_width(f32::INFINITY);
        let resp = ui.add(edit);
        resp.request_focus();
        if resp.changed() {
            self.cursor = 0;
        }
        w::rule(ui);
        let mut chosen = None;
        egui::ScrollArea::vertical().max_height(360.0).auto_shrink([false, true]).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for (at, &i) in found.iter().enumerate() {
                let Some(entry) = entries.get(i) else { continue };
                let row = entry_row(ui, entry, at == self.cursor);
                if at == self.cursor && moved {
                    row.scroll_to_me(None);
                }
                if row.hovered() && ui.input(|inp| inp.pointer.delta() != Vec2::ZERO) {
                    self.cursor = at;
                }
                if row.clicked() {
                    chosen = Some(i);
                }
            }
            if found.is_empty() {
                ui.add_space(theme::S4);
                ui.vertical_centered(|ui| ui.label(theme::T_13.rich("Rien ne correspond.", theme::SUB)));
                ui.add_space(theme::S4);
            }
        });
        chosen
    }
}

fn entry_row(ui: &mut egui::Ui, entry: &Entry, on: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::click());
    if on {
        ui.painter().rect_filled(rect, theme::r(theme::R_SM), theme::HOVER_CTRL);
    }
    let icon = egui::Rect::from_center_size(Pos2::new(rect.left() + 18.0, rect.center().y), Vec2::splat(14.0));
    icons::paint(ui.painter(), entry.icon, icon, theme::SUB2);
    let kind = w::galley(ui, theme::T_XS, entry.kind, theme::SUB, 140.0);
    let room = rect.width() - 56.0 - kind.size().x;
    let label = w::galley(ui, theme::T_13, &text::line(&entry.label), theme::TEXT, room);
    ui.painter().galley(Pos2::new(rect.left() + 36.0, rect.center().y - label.size().y / 2.0), label, theme::TEXT);
    let at = Pos2::new(rect.right() - 10.0 - kind.size().x, rect.center().y - kind.size().y / 2.0);
    ui.painter().galley(at, kind, theme::SUB);
    w::hand(ui, &resp);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_term_must_match() {
        let entries =
            [Entry::new(Icon::Overview, "Mettre à jour nginx", "Geste"), Entry::new(Icon::Server, "web-1", "Machine")];
        let find = |q: &str| Palette { open: true, query: q.into(), cursor: 0 }.matches(&entries);
        assert_eq!(find(""), [0, 1]);
        assert_eq!(find("geste nginx"), [0]);
        assert_eq!(find("a jour"), [0]);
        assert_eq!(find("nginx machine").len(), 0);
    }
}
