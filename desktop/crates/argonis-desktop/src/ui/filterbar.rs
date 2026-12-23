//! La barre de filtres, la même pour chaque tableau : les presets en onglets (avec leur nombre),
//! la recherche, puis les règles en puces « champ · opérateur · valeur » que l'on modifie sur
//! place. Un filtre à plusieurs niveaux (ET et OU mêlés) se compose dans l'éditeur avancé.

use eframe::egui::{self, Id, Popup, PopupCloseBehavior, Sense, Vec2};

use super::icons::{self, Icon};
use super::widgets::{self as w, ButtonKind};
use super::{grid, theme};
use crate::common::text;
use crate::table::filter::{Arity, Group, Node, Op, Rule};
use crate::table::layout::{Prefs, Preset};
use crate::table::query::Query;
use crate::table::{Field, Kind, Schema};

/// Un preset montré en onglet
pub struct Tab {
    pub name: String,
    pub count: usize,
    /// Enregistré par la personne : on peut le supprimer
    pub own: bool,
}

#[derive(Default)]
pub struct BarOutput {
    pub query_changed: bool,
    /// Onglet cliqué
    pub preset: Option<usize>,
    /// Enregistrer le filtre courant sous ce nom
    pub save: Option<String>,
    pub delete: Option<usize>,
    pub layout_changed: bool,
}

pub struct Bar<'a> {
    pub schema: &'static Schema,
    pub tabs: &'a [Tab],
    /// L'onglet dont le filtre est en place ; None quand il a été modifié
    pub active: Option<usize>,
    /// Lignes montrées sur le total
    pub shown: (usize, usize),
}

/// L'identifiant du champ de recherche : « / » y place le curseur
pub fn search_id() -> Id {
    Id::unique("table-search")
}

impl Bar<'_> {
    pub fn show(&self, ui: &mut egui::Ui, query: &mut Query, prefs: &mut Prefs) -> BarOutput {
        let mut out = BarOutput::default();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(theme::S1);
            self.tabs(ui, &mut out);
        });
        ui.add_space(theme::S2);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(theme::S2);
            search(ui, query, &mut out);
            // Un « ou » à la racine ne se découpe pas en puces : une règle ajoutée l'élargirait
            if !query.filter.any || query.filter.nodes.len() < 2 {
                chips(ui, self.schema, &mut query.filter, &mut out);
                add_button(ui, self.schema, &mut query.filter, &mut out);
            } else {
                advanced_chip(ui, self.schema, &query.filter);
            }
            advanced(ui, self.schema, &mut query.filter, &mut out);
            if self.active.is_none() {
                modified(ui, &mut out);
            }
            // À la suite, et non collé à droite : avec le panneau ouvert, la barre passe à la ligne
            columns_button(ui, self.schema, prefs, &mut out);
            let (shown, total) = self.shown;
            let count = if shown == total { format!("{total} lignes") } else { format!("{shown} sur {total}") };
            ui.label(theme::T_XS.rich(count, theme::SUB));
        });
        out
    }

    fn tabs(&self, ui: &mut egui::Ui, out: &mut BarOutput) {
        for (i, tab) in self.tabs.iter().enumerate() {
            let on = self.active == Some(i);
            let resp = preset_tab(ui, tab, on);
            if resp.clicked() {
                out.preset = Some(i);
            }
            if tab.own && deletes(&resp) {
                out.delete = Some(i);
            }
        }
    }
}

/// Le filtre ne correspond à aucun preset : le garder sous un nom, ou revenir
fn modified(ui: &mut egui::Ui, out: &mut BarOutput) {
    let save = w::button_ex(ui, Some(Icon::Plus), "Enregistrer", ButtonKind::Ghost, true);
    Popup::menu(&save).close_behavior(PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
        ui.set_min_width(240.0);
        let id = Id::unique("preset-name");
        let mut name: String = ui.data(|d| d.get_temp(id)).unwrap_or_default();
        ui.label(theme::T_XS.rich("Nom du preset", theme::SUB));
        let field = w::text_field(ui, &mut name, "Mes urgences", 220.0);
        field.request_focus();
        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
        let ok = !name.trim().is_empty();
        if (w::button_ex(ui, Some(Icon::Check), "Garder", ButtonKind::Primary, ok).clicked() || enter) && ok {
            out.save = Some(name.trim().chars().take(32).collect());
            name.clear();
            ui.close();
        }
        ui.data_mut(|d| d.insert_temp(id, name));
    });
}

/// Le menu d'un preset enregistré ; rend vrai s'il faut le supprimer
fn deletes(resp: &egui::Response) -> bool {
    let mut delete = false;
    Popup::context_menu(resp).show(|ui| {
        if ui.button("Supprimer ce preset").clicked() {
            delete = true;
            ui.close();
        }
    });
    delete
}

fn preset_tab(ui: &mut egui::Ui, tab: &Tab, on: bool) -> egui::Response {
    let label = w::galley(ui, theme::T_13.strong(), &text::line(&tab.name), egui::Color32::PLACEHOLDER, 180.0);
    let count = w::galley(ui, theme::T_XS, &tab.count.to_string(), egui::Color32::PLACEHOLDER, 80.0);
    let size = Vec2::new(label.size().x + count.size().x + 30.0, 30.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    let p = ui.painter();
    let ink = if on { theme::ON_TEXT } else { theme::lerp(theme::SUB2, theme::TEXT, hover) };
    let fill = if on { theme::TEXT } else { theme::HOVER_CTRL.gamma_multiply(hover) };
    p.rect_filled(rect, theme::r(theme::R_MD), fill);
    let x = rect.left() + 11.0;
    let lw = label.size().x;
    p.galley(egui::pos2(x, rect.center().y - label.size().y / 2.0), label, ink);
    let dim = if on { theme::ON_TEXT.gamma_multiply(0.6) } else { theme::SUB };
    p.galley(egui::pos2(x + lw + 8.0, rect.center().y - count.size().y / 2.0), count, dim);
    w::hand(ui, &resp);
    resp
}

fn search(ui: &mut egui::Ui, query: &mut Query, out: &mut BarOutput) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(240.0, 32.0), Sense::hover());
    ui.painter().rect_filled(rect, theme::r(theme::R_MD), theme::FIELD);
    let icon = egui::Rect::from_center_size(egui::pos2(rect.left() + 16.0, rect.center().y), Vec2::splat(13.0));
    icons::paint(ui.painter(), Icon::Search, icon, theme::SUB);
    let inner = egui::Rect::from_min_max(rect.min + Vec2::new(30.0, 0.0), rect.max - Vec2::new(8.0, 0.0));
    let edit = egui::TextEdit::singleline(&mut query.search)
        .id(search_id())
        .hint_text(theme::T_13.rich("Rechercher  ( / )", theme::DISABLED_TEXT))
        .frame(egui::Frame::NONE)
        .margin(egui::Margin::ZERO)
        .align(egui::Align2::LEFT_CENTER)
        .desired_width(inner.width())
        .font(theme::T_13.font());
    // Dans un enfant : poser le champ ne déplace pas ce qui suit dans la barre
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner));
    let resp = child.add_sized(inner.size(), edit);
    if resp.has_focus() {
        theme::focus_ring(ui.painter(), rect, theme::R_MD);
    }
    if resp.changed() {
        out.query_changed = true;
    }
}

/// La partie d'une puce : un segment cliquable
fn segment(ui: &mut egui::Ui, label: &str, ink: egui::Color32) -> egui::Response {
    let g = w::galley(ui, theme::T_13, &text::line(label), ink, 220.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 16.0, 30.0), Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    ui.painter().rect_filled(rect, 0.0, theme::lerp(theme::CARD, theme::HOVER_CTRL, hover));
    ui.painter().galley(egui::pos2(rect.left() + 8.0, rect.center().y - g.size().y / 2.0), g, ink);
    w::hand(ui, &resp);
    resp
}

fn field_of<'a>(schema: &'a Schema, rule: &Rule) -> Option<&'a Field> {
    schema.fields.iter().find(|f| f.id == rule.field)
}

fn chips(ui: &mut egui::Ui, schema: &'static Schema, filter: &mut Group, out: &mut BarOutput) {
    let mut remove = None;
    for (i, node) in filter.nodes.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 1.0;
            let removed = match node {
                Node::Rule(rule) => chip(ui, schema, (i, rule), out),
                Node::Group(group) => group_chip(ui, schema, group),
            };
            if removed {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        filter.nodes.remove(i);
        out.query_changed = true;
    }
}

/// Un groupe en une puce, lu en toutes lettres ; il se modifie avec « Avancé »
fn group_chip(ui: &mut egui::Ui, schema: &'static Schema, group: &Group) -> bool {
    segment(ui, &summary(schema, group), theme::SUB2).on_hover_text("Se modifie avec « Avancé »");
    segment(ui, "×", theme::SUB).on_hover_text("Retirer ce groupe").clicked()
}

fn summary(schema: &'static Schema, group: &Group) -> String {
    let part = |node: &Node| match node {
        Node::Rule(rule) => field_of(schema, rule).map_or_else(
            || rule.field.clone(),
            |f| format!("{} {} {}", f.label, rule.op.label(), rule.value_text(f)).trim_end().to_owned(),
        ),
        Node::Group(inner) => format!("({})", summary(schema, inner)),
    };
    let link = if group.any { " ou " } else { " et " };
    group.nodes.iter().map(part).collect::<Vec<_>>().join(link)
}

fn chip_id(i: usize) -> Id {
    Id::unique(("chip-value", i))
}

/// Une puce ; rend vrai s'il faut la retirer
fn chip(ui: &mut egui::Ui, schema: &'static Schema, (i, rule): (usize, &mut Rule), out: &mut BarOutput) -> bool {
    let Some(field) = field_of(schema, rule) else {
        segment(ui, &format!("Champ inconnu : {}", rule.field), theme::GOLD);
        return segment(ui, "×", theme::SUB).clicked();
    };
    segment(ui, field.label, theme::SUB2);
    let op = segment(ui, rule.op.label(), theme::SUB);
    Popup::menu(&op).show(|ui| {
        for &o in Op::of(field.kind) {
            if ui.selectable_label(o == rule.op, o.label()).clicked() {
                rule.set_op(o, field.kind);
                out.query_changed = true;
                ui.close();
            }
        }
    });
    if rule.op.arity(field.kind) != Arity::None {
        let missing = !rule.complete(field.kind);
        let shown = if missing { "choisir…".to_owned() } else { rule.value_text(field) };
        let value = segment(ui, &shown, if missing { theme::GOLD } else { theme::TEXT });
        Popup::menu(&value).id(chip_id(i)).close_behavior(PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
            ui.set_min_width(200.0);
            out.query_changed |= value_editor(ui, field, rule);
        });
    }
    segment(ui, "×", theme::SUB).on_hover_text("Retirer cette règle").clicked()
}

/// L'éditeur d'une valeur, selon la nature du champ
fn value_editor(ui: &mut egui::Ui, field: &Field, rule: &mut Rule) -> bool {
    match field.kind {
        Kind::Choice => choices(ui, field, rule),
        Kind::Bool => boolean(ui, rule),
        Kind::Date => days(ui, rule),
        Kind::Text | Kind::Number => inputs(ui, field.kind, rule),
    }
}

fn choices(ui: &mut egui::Ui, field: &Field, rule: &mut Rule) -> bool {
    let mut changed = false;
    for &(code, label) in field.choices {
        let mut on = rule.values.iter().any(|v| v == code);
        if ui.checkbox(&mut on, label).changed() {
            rule.values.retain(|v| v != code);
            if on {
                rule.values.push(code.to_owned());
            }
            changed = true;
        }
    }
    changed
}

fn boolean(ui: &mut egui::Ui, rule: &mut Rule) -> bool {
    let mut changed = false;
    for (value, label) in [("true", "oui"), ("false", "non")] {
        if ui.radio(rule.values.first().is_some_and(|v| v == value), label).clicked() {
            rule.values = vec![value.to_owned()];
            changed = true;
        }
    }
    changed
}

fn days(ui: &mut egui::Ui, rule: &mut Rule) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        for n in ["1", "7", "30", "90"] {
            if ui.selectable_label(rule.values.first().is_some_and(|v| v == n), format!("{n} j")).clicked() {
                rule.values = vec![n.to_owned()];
                changed = true;
            }
        }
    });
    changed | inputs(ui, Kind::Number, rule)
}

/// Une ou deux saisies libres
fn inputs(ui: &mut egui::Ui, kind: Kind, rule: &mut Rule) -> bool {
    let wanted = if rule.op == Op::Between { 2 } else { 1 };
    let mut changed = false;
    for at in 0..wanted {
        let mut value = rule.values.get(at).cloned().unwrap_or_default();
        let hint = match (kind, wanted, at) {
            (Kind::Number, 2, 0) => "de",
            (Kind::Number, 2, _) => "à",
            (Kind::Number, ..) => "nombre",
            _ => "texte",
        };
        let field = w::text_field(ui, &mut value, hint, 200.0);
        if at == 0 && ui.memory(|m| m.focused().is_none()) {
            field.request_focus();
        }
        if field.changed() {
            rule.values.resize(rule.values.len().max(wanted), String::new());
            if let Some(slot) = rule.values.get_mut(at) {
                *slot = value;
            }
            changed = true;
        }
        if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            ui.close();
        }
    }
    changed
}

/// « + Filtrer » : la liste des champs, puis la valeur s'ouvre aussitôt
fn add_button(ui: &mut egui::Ui, schema: &'static Schema, filter: &mut Group, out: &mut BarOutput) {
    let label = if filter.is_empty() { "Filtrer" } else { "" };
    let add =
        w::button_ex(ui, Some(Icon::Plus), label, ButtonKind::Ghost, true).on_hover_text("Ajouter une règle au filtre");
    Popup::menu(&add).show(|ui| {
        ui.set_min_width(200.0);
        egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
            for field in schema.fields.iter().filter(|f| f.id != "target_id") {
                if ui.button(field.label).clicked() {
                    add_rule(ui, field, filter, out);
                }
            }
        });
    });
}

/// Ajoute une règle sur ce champ ; son choix de valeur s'ouvre aussitôt
fn add_rule(ui: &egui::Ui, field: &Field, filter: &mut Group, out: &mut BarOutput) {
    let rule = Rule::blank(field);
    let ready = rule.complete(field.kind);
    // Avec une seule règle, « ou » et « et » se valent : la nouvelle doit restreindre
    filter.any = false;
    filter.nodes.push(Node::Rule(rule));
    out.query_changed |= ready;
    ui.close();
    if !ready {
        Popup::open_id(ui.ctx(), chip_id(filter.nodes.len() - 1));
    }
}

fn advanced_chip(ui: &mut egui::Ui, schema: &'static Schema, filter: &Group) {
    let shown = egui::Label::new(theme::T_13.rich(summary(schema, filter), theme::SUB2)).truncate();
    ui.add(shown).on_hover_text("Se modifie avec « Avancé »");
}

/// L'éditeur avancé : des groupes « toutes » ou « au moins une », imbriqués
fn advanced(ui: &mut egui::Ui, schema: &'static Schema, filter: &mut Group, out: &mut BarOutput) {
    let button =
        w::button_ex(ui, None, "Avancé", ButtonKind::Ghost, true).on_hover_text("Combiner les règles avec ET et OU");
    Popup::menu(&button).close_behavior(PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
        ui.set_min_width(520.0);
        egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
            out.query_changed |= group_editor(ui, schema, filter, 0);
        });
        if !filter.is_empty() && ui.button("Tout effacer").clicked() {
            *filter = Group::default();
            out.query_changed = true;
        }
    });
}

fn group_editor(ui: &mut egui::Ui, schema: &'static Schema, group: &mut Group, depth: usize) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        for (any, label) in [(false, "Toutes les règles (ET)"), (true, "Au moins une (OU)")] {
            if ui.selectable_label(group.any == any, label).clicked() && group.any != any {
                group.any = any;
                changed = true;
            }
        }
    });
    let mut remove = None;
    for (i, node) in group.nodes.iter_mut().enumerate() {
        ui.push_id(i, |ui| {
            let (gone, edited) = node_editor(ui, schema, node, depth);
            changed |= edited;
            if gone {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        group.nodes.remove(i);
        changed = true;
    }
    changed | group_footer(ui, schema, group, depth)
}

/// (à retirer, modifié)
fn node_editor(ui: &mut egui::Ui, schema: &'static Schema, node: &mut Node, depth: usize) -> (bool, bool) {
    let mut changed = false;
    let mut gone = false;
    match node {
        Node::Rule(rule) => {
            ui.horizontal(|ui| {
                changed = rule_editor(ui, schema, rule);
                gone = ui.button("×").on_hover_text("Retirer").clicked();
            });
        }
        Node::Group(inner) => {
            egui::Frame::new().fill(theme::INSET).inner_margin(egui::Margin::same(8)).show(ui, |ui| {
                changed = group_editor(ui, schema, inner, depth + 1);
                gone = ui.button("Retirer le groupe").clicked();
            });
        }
    }
    (gone, changed)
}

fn rule_editor(ui: &mut egui::Ui, schema: &'static Schema, rule: &mut Rule) -> bool {
    let mut changed = false;
    let field = field_of(schema, rule);
    ui.menu_button(field.map_or(rule.field.as_str(), |f| f.label).to_owned(), |ui| {
        for f in schema.fields.iter().filter(|f| f.id != "target_id") {
            if ui.button(f.label).clicked() {
                *rule = Rule::blank(f);
                changed = true;
                ui.close();
            }
        }
    });
    let Some(field) = field_of(schema, rule) else { return changed };
    ui.menu_button(rule.op.label(), |ui| {
        for &o in Op::of(field.kind) {
            if ui.button(o.label()).clicked() {
                rule.set_op(o, field.kind);
                changed = true;
                ui.close();
            }
        }
    });
    if rule.op.arity(field.kind) != Arity::None {
        let shown = if rule.complete(field.kind) { rule.value_text(field) } else { "choisir…".to_owned() };
        egui::containers::menu::MenuButton::new(text::line(&shown).into_owned())
            .config(egui::containers::menu::MenuConfig::new().close_behavior(PopupCloseBehavior::CloseOnClickOutside))
            .ui(ui, |ui| changed |= value_editor(ui, field, rule));
    }
    changed
}

fn group_footer(ui: &mut egui::Ui, schema: &'static Schema, group: &mut Group, depth: usize) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        if ui.button("+ règle").clicked()
            && let Some(first) = schema.fields.first()
        {
            group.nodes.push(Node::Rule(Rule::blank(first)));
            changed = true;
        }
        if depth < 2 && ui.button("+ groupe").clicked() {
            group.nodes.push(Node::Group(Group { any: !group.any, nodes: Vec::new() }));
            changed = true;
        }
    });
    changed
}

/// « Colonnes » : ce qu'on montre
fn columns_button(ui: &mut egui::Ui, schema: &'static Schema, prefs: &mut Prefs, out: &mut BarOutput) {
    let button = w::button_ex(ui, None, "Colonnes", ButtonKind::Ghost, true);
    Popup::menu(&button).close_behavior(PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
        ui.set_min_width(200.0);
        let mut grid_out = grid::Output::default();
        grid::columns_menu(ui, schema, prefs, &mut grid_out);
        out.layout_changed |= grid_out.layout_changed;
    });
}

/// Le filtre et le tri d'un preset sont-ils ceux de la question ?
pub fn matches_preset(query: &Query, preset: &Preset) -> bool {
    query.filter == preset.filter && query.search.trim().is_empty()
}
